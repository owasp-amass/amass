// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ApprovalLinks lets a user approve an action in a browser when their
// assistant cannot show an approval dialog. The assistant gets only a link;
// nothing happens until the user opens it and presses Approve, which a model
// fetching the page cannot do: approval is a form POST from a local page.
//
// With Path set, a link survives a restart of the server: each link's tool
// call (ApprovalCall) is kept in that file, under a hash of the link's ID
// (the ID itself, which grants the action, is never written), and a link the
// restarted server does not hold in memory is carried out by Replay, which
// makes the same tool call again and runs it only if it still asks the user
// for the same thing.
type ApprovalLinks struct {
	BaseURL string
	TTL     time.Duration
	Now     func() time.Time
	// Path is the file that keeps the links awaiting approval across a
	// restart; empty keeps them in memory only.
	Path string

	mu      sync.Mutex
	pending map[string]*pendingApproval
	// replay carries out a kept link after a restart (SetReplay), and
	// declineReplay records a kept link's decline (SetDeclineReplay).
	replay        func(ctx context.Context, call ApprovalCall, message string) (string, error)
	declineReplay func(ctx context.Context, call ApprovalCall) (string, error)
	// kept are the links in Path, by key (keyOf), loaded once.
	kept   map[string]keptApproval
	loaded bool
	// history is what became of the links given in the last week, by key
	// (keyOf), loaded once (loadHistory).
	history map[string]*LinkOutcome
}

// ApprovalCall is the tool call a link approves: the tool, its arguments
// and the client that made the call.
type ApprovalCall struct {
	Tool   string          `json:"tool"`
	Args   json.RawMessage `json:"args"`
	Client string          `json:"client,omitempty"`
}

// keptApproval is a link as Path keeps it.
type keptApproval struct {
	Message string       `json:"message"`
	Expires time.Time    `json:"expires"`
	Call    ApprovalCall `json:"call"`
}

type pendingApproval struct {
	message string
	act     func() (string, error)
	// decline records the user's no, for an action whose no is a decision
	// too (rejecting a proposal); nil when declining only discards it.
	decline func() (string, error)
	expires time.Time
}

const (
	approvalPrefix     = "/approve/"
	defaultApprovalTTL = 15 * time.Minute
	maxApprovals       = 64
	// replayTimeout bounds a kept link's tool call after a restart.
	replayTimeout = 2 * time.Minute
)

func (a *ApprovalLinks) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}

	return time.Now()
}

// SetReplay sets how a link kept across a restart is carried out: the same
// tool call is made again and runs only if its message is the one the link
// showed.
func (a *ApprovalLinks) SetReplay(replay func(ctx context.Context, call ApprovalCall, message string) (string,
	error)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.replay = replay
}

// SetDeclineReplay sets how a kept link's decline is recorded after a
// restart, for an action whose no is a decision too.
func (a *ApprovalLinks) SetDeclineReplay(decline func(ctx context.Context, call ApprovalCall) (string, error)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.declineReplay = decline
}

// keyOf is the key a link is kept under: a hash of its ID, so the file does
// not hold what grants the action.
func keyOf(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

// New records an action awaiting approval and returns its link. The link
// lasts until the server restarts; NewCall keeps one across a restart.
func (a *ApprovalLinks) New(message string, act func() (string, error)) (string, time.Time, error) {
	return a.NewCall(message, nil, act, nil)
}

// NewCall records an action awaiting approval and returns its link; with
// call and Path, the link is also kept for after a restart. decline, when
// not nil, records the user's no (Decline on the page).
func (a *ApprovalLinks) NewCall(message string, call *ApprovalCall, act, decline func() (string, error)) (string,
	time.Time, error) {
	if a.BaseURL == "" {
		return "", time.Time{}, errors.New("the server does not know its public URL (AMASS_MCP_PUBLIC_URL)")
	}

	id := newSessionID()
	if id == "" {
		return "", time.Time{}, errors.New("could not create a link")
	}

	ttl := a.TTL
	if ttl <= 0 {
		ttl = defaultApprovalTTL
	}

	expires := a.now().Add(ttl)

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending == nil {
		a.pending = map[string]*pendingApproval{}
	}
	for k, p := range a.pending {
		if a.now().After(p.expires) {
			delete(a.pending, k)
		}
	}
	if len(a.pending) >= maxApprovals {
		return "", time.Time{}, errors.New("too many actions await approval; wait for them to expire")
	}

	a.pending[id] = &pendingApproval{message: message, act: act, decline: decline, expires: expires}
	a.given(id, message, expires)
	if call != nil && a.Path != "" {
		a.loadKept()
		a.kept[keyOf(id)] = keptApproval{Message: message, Expires: expires, Call: *call}
		a.saveKept()
	}
	return strings.TrimSuffix(a.BaseURL, "/") + approvalPrefix + id, expires, nil
}

func (a *ApprovalLinks) get(id string, take bool) (*pendingApproval, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	key := keyOf(id)
	p, ok := a.pending[id]
	if !ok {
		p, ok = a.fromKept(key)
	}
	if take {
		delete(a.pending, id)
		a.forget(key)
	}
	if !ok || a.now().After(p.expires) {
		delete(a.pending, id)
		a.forget(key)
		return nil, false
	}

	return p, true
}

// fromKept is a link the server kept from before it restarted, carried out
// by replay. The caller holds a.mu.
func (a *ApprovalLinks) fromKept(key string) (*pendingApproval, bool) {
	if a.Path == "" {
		return nil, false
	}
	a.loadKept()
	k, ok := a.kept[key]
	if !ok {
		return nil, false
	}

	replay, declineReplay := a.replay, a.declineReplay
	p := &pendingApproval{message: k.Message, expires: k.Expires, act: func() (string, error) {
		if replay == nil {
			return "", errors.New("the server restarted since this link was given and cannot carry it out; " +
				"nothing was done: ask your assistant again")
		}
		ctx, cancel := context.WithTimeout(context.Background(), replayTimeout)
		defer cancel()
		return replay(ctx, k.Call, k.Message)
	}}
	if declineReplay != nil {
		p.decline = func() (string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), replayTimeout)
			defer cancel()
			return declineReplay(ctx, k.Call)
		}
	}
	return p, true
}

// forget drops a kept link. The caller holds a.mu.
func (a *ApprovalLinks) forget(key string) {
	if a.Path == "" {
		return
	}
	a.loadKept()
	if _, ok := a.kept[key]; ok {
		delete(a.kept, key)
		a.saveKept()
	}
}

// loadKept reads Path once. The caller holds a.mu.
func (a *ApprovalLinks) loadKept() {
	if a.loaded {
		return
	}
	a.loaded = true
	a.kept = map[string]keptApproval{}
	data, err := os.ReadFile(a.Path)
	if err != nil {
		return
	}
	_ = json.Unmarshal(data, &a.kept)
}

// saveKept writes the links still awaiting approval to Path, readable by
// this user only. The caller holds a.mu.
func (a *ApprovalLinks) saveKept() {
	for k, v := range a.kept {
		if a.now().After(v.Expires) {
			delete(a.kept, k)
		}
	}
	data, err := json.Marshal(a.kept)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(a.Path), 0o700); err != nil {
		return
	}
	tmp := a.Path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, a.Path)
}

var approvalPage = template.Must(template.New("approve").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="same-origin"><title>Approve an Amass action</title>
<style>body{font:16px system-ui,sans-serif;max-width:52rem;margin:3rem auto;padding:0 1rem;color:#1d1d1f}
pre{white-space:pre-wrap;background:#f4f4f6;padding:1rem;border-radius:6px;font:inherit}
button{margin:1rem .6rem 0 0;padding:.6rem 1.4rem;font:inherit}</style></head><body>
{{if .Result}}<h1>{{.Title}}</h1><pre>{{.Result}}</pre><p>You can close this page and return to your assistant.</p>
{{else}}<h1>Your assistant asks to:</h1><pre>{{.Message}}</pre>
<form method="post"><button name="decision" value="approve" type="submit">Approve</button>
<button name="decision" value="decline" type="submit">Decline</button></form>{{end}}</body></html>`))

// ServeHTTP shows an action and carries out the user's decision once.
func (a *ApprovalLinks) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
	if !validOrigin(r) {
		http.Error(w, "origin forbidden", http.StatusForbidden)
		return
	}

	id := strings.TrimPrefix(r.URL.Path, approvalPrefix)
	page := struct{ Message, Title, Result string }{}
	gone := "This link has expired or was already used. Ask your assistant again if the action is still wanted."
	switch r.Method {
	case http.MethodGet:
		p, ok := a.get(id, false)
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			page.Title, page.Result = "Nothing to approve", gone
			break
		}

		page.Message = p.message
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}

		p, ok := a.get(id, true)
		switch {
		case !ok:
			w.WriteHeader(http.StatusNotFound)
			page.Title, page.Result = "Nothing to approve", gone
		case r.PostForm.Get("decision") != "approve":
			page.Title, page.Result = "Declined", "Nothing was done."
			if p.decline != nil {
				out, err := p.decline()
				switch {
				case err != nil:
					page.Result = "Nothing was done, but recording the decline failed: " + err.Error()
				case out != "":
					page.Result = out
				}
			}
			a.decided(id, LinkDeclined, page.Result)
		default:
			out, err := p.act()
			if err != nil {
				page.Title, page.Result = "Approved, but it failed", err.Error()
				a.decided(id, LinkFailed, page.Result)
			} else {
				page.Title, page.Result = "Approved", out
				a.decided(id, LinkApproved, out)
			}
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "use GET or POST", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = approvalPage.Execute(w, page)
}
