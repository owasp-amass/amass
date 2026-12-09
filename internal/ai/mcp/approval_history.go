// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// What became of an approval link (LinkOutcome.Status).
const (
	LinkAwaiting = "awaiting"
	LinkApproved = "approved"
	LinkFailed   = "approved, but it failed"
	LinkDeclined = "declined"
	LinkExpired  = "expired unused"
)

const (
	// linkHistoryKeep is how long a link's outcome is listed, and
	// maxLinkHistory how many are kept at most.
	linkHistoryKeep = 7 * 24 * time.Hour
	maxLinkHistory  = 200
)

// LinkOutcome is what became of an approval link: what it asked, when it
// was given and expires, and whether the user approved it (and how that
// went), declined it or let it expire. The link's ID, which grants the
// action, is not kept.
type LinkOutcome struct {
	Message string    `json:"message"`
	Given   time.Time `json:"given"`
	Expires time.Time `json:"expires"`
	Status  string    `json:"status"`
	Decided time.Time `json:"decided,omitzero"`
	Result  string    `json:"result,omitempty"`
}

// historyPath is the file that keeps the links' outcomes beside Path; empty
// keeps them in memory only.
func (a *ApprovalLinks) historyPath() string {
	if a.Path == "" {
		return ""
	}
	return strings.TrimSuffix(a.Path, filepath.Ext(a.Path)) + "-history.json"
}

// loadHistory reads the history once. The caller holds a.mu.
func (a *ApprovalLinks) loadHistory() {
	if a.history != nil {
		return
	}
	a.history = map[string]*LinkOutcome{}
	if p := a.historyPath(); p != "" {
		if data, err := os.ReadFile(p); err == nil {
			_ = json.Unmarshal(data, &a.history)
		}
	}
}

// saveHistory drops outcomes older than linkHistoryKeep, keeps the newest
// maxLinkHistory and writes the rest, readable by this user only. The
// caller holds a.mu.
func (a *ApprovalLinks) saveHistory() {
	for k, o := range a.history {
		if a.now().Sub(o.Given) > linkHistoryKeep {
			delete(a.history, k)
		}
	}
	if len(a.history) > maxLinkHistory {
		keys := make([]string, 0, len(a.history))
		for k := range a.history {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(x, y string) int { return a.history[y].Given.Compare(a.history[x].Given) })
		for _, k := range keys[maxLinkHistory:] {
			delete(a.history, k)
		}
	}

	p := a.historyPath()
	if p == "" {
		return
	}
	data, err := json.Marshal(a.history)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, p)
}

// given records a new link as awaiting. The caller holds a.mu.
func (a *ApprovalLinks) given(id, message string, expires time.Time) {
	a.loadHistory()
	a.history[keyOf(id)] = &LinkOutcome{Message: message, Given: a.now(), Expires: expires, Status: LinkAwaiting}
	a.saveHistory()
}

// decided records what the user did with a link.
func (a *ApprovalLinks) decided(id, status, result string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.loadHistory()
	o, ok := a.history[keyOf(id)]
	if !ok {
		return
	}
	o.Status, o.Decided, o.Result = status, a.now(), result
	a.saveHistory()
}

// Outcomes returns what became of the links given in the last week, newest
// first; a link still awaiting approval past its expiry is expired.
func (a *ApprovalLinks) Outcomes() []LinkOutcome {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.loadHistory()
	out := make([]LinkOutcome, 0, len(a.history))
	for _, o := range a.history {
		c := *o
		if c.Status == LinkAwaiting && a.now().After(c.Expires) {
			c.Status = LinkExpired
		}
		out = append(out, c)
	}
	slices.SortFunc(out, func(x, y LinkOutcome) int { return y.Given.Compare(x.Given) })
	return out
}

// OutcomesText lists what became of the approval links, newest first.
func OutcomesText(outcomes []LinkOutcome) string {
	if len(outcomes) == 0 {
		return "No approval links were given in the last week."
	}
	counts := map[string]int{}
	for _, o := range outcomes {
		counts[o.Status]++
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d approval link(s) in the last week:", len(outcomes))
	for _, s := range []string{LinkAwaiting, LinkApproved, LinkFailed, LinkDeclined, LinkExpired} {
		if counts[s] > 0 {
			fmt.Fprintf(&b, " %d %s;", counts[s], s)
		}
	}
	b.WriteString("\n")
	for _, o := range outcomes {
		when := "given " + o.Given.Local().Format("Jan 2 15:04")
		switch {
		case o.Status == LinkAwaiting:
			when += ", expires " + o.Expires.Local().Format("15:04")
		case !o.Decided.IsZero():
			when += ", " + o.Status + " " + o.Decided.Local().Format("Jan 2 15:04")
		}
		fmt.Fprintf(&b, "\n[%s] %s\n  %s\n", o.Status, when, strings.ReplaceAll(strings.TrimSpace(o.Message), "\n",
			"\n  "))
		if r := strings.TrimSpace(o.Result); r != "" && o.Status != LinkApproved {
			fmt.Fprintf(&b, "  result: %s\n", strings.ReplaceAll(r, "\n", "\n  "))
		}
	}
	return b.String()
}
