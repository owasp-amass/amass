// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/secrets"
)

// KeyLinks issues one-time pages where a user enters a data source's
// credentials in a browser. The credentials go from the form to the
// database's encrypted store and never reach the assistant: the assistant
// only sees the link. A link works once and expires after TTL.
type KeyLinks struct {
	// BaseURL is how the user's browser reaches this server, such as
	// http://127.0.0.1:18090.
	BaseURL string
	// Store is the database's encrypted store the credentials go to.
	Store *secrets.Store
	// Keyed are the data sources that need credentials, with the fields each
	// reads; a link is issued only for one of them, and asks for its fields.
	Keyed map[string][]string
	TTL   time.Duration
	Now   func() time.Time

	mu    sync.Mutex
	links map[string]keyLink
}

type keyLink struct {
	set     string
	source  string
	fields  []string
	expires time.Time
}

const (
	keyLinkPrefix     = "/datasource-key/"
	defaultKeyLinkTTL = 15 * time.Minute
	maxKeyLinks       = 64
)

func (k *KeyLinks) now() time.Time {
	if k.Now != nil {
		return k.Now()
	}

	return time.Now()
}

// New issues a link for one data source's credentials in a credential set
// ("" for the shared set).
func (k *KeyLinks) New(source, set string) (string, time.Time, error) {
	if set = strings.TrimSpace(set); set == "" {
		set = config.DefaultCredentialSet
	}
	if !config.ValidCredentialSet(set) {
		return "", time.Time{}, fmt.Errorf("%q is not a credential set name (lower-case letters, digits, '-' and '_')",
			set)
	}
	source = strings.TrimSpace(source)
	if source == "" || strings.ContainsAny(source, "\n\r:#/?") || len(source) > 64 {
		return "", time.Time{}, errors.New("invalid data source name")
	}
	name, fields, ok := k.keyed(source)
	if !ok {
		return "", time.Time{}, fmt.Errorf("%s is not a data source that needs credentials; list_data_sources lists them",
			source)
	}
	if k.Store == nil {
		return "", time.Time{}, errors.New("the server has no secrets key to store credentials with")
	}
	if k.BaseURL == "" {
		return "", time.Time{}, errors.New("the server does not know its public URL (AMASS_MCP_PUBLIC_URL)")
	}

	id := newSessionID()
	if id == "" {
		return "", time.Time{}, errors.New("could not create a link")
	}

	ttl := k.TTL
	if ttl <= 0 {
		ttl = defaultKeyLinkTTL
	}

	expires := k.now().Add(ttl)
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.links == nil {
		k.links = map[string]keyLink{}
	}
	for t, l := range k.links {
		if k.now().After(l.expires) {
			delete(k.links, t)
		}
	}
	if len(k.links) >= maxKeyLinks {
		return "", time.Time{}, errors.New("too many open key links; wait for them to expire")
	}

	k.links[id] = keyLink{set: set, source: name, fields: fields, expires: expires}
	return strings.TrimSuffix(k.BaseURL, "/") + keyLinkPrefix + id, expires, nil
}

// keyed returns a data source that needs credentials, by its name in any
// case, and its fields.
func (k *KeyLinks) keyed(source string) (string, []string, bool) {
	for name, fields := range k.Keyed {
		if strings.EqualFold(name, source) {
			return name, fields, true
		}
	}
	return "", nil, false
}

// peek returns a live link without using it.
func (k *KeyLinks) peek(id string) (keyLink, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	l, ok := k.links[id]
	if !ok || k.now().After(l.expires) {
		delete(k.links, id)
		return keyLink{}, false
	}

	return l, true
}

// take uses a link up.
func (k *KeyLinks) take(id string) (keyLink, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	l, ok := k.links[id]
	delete(k.links, id)
	if !ok || k.now().After(l.expires) {
		return keyLink{}, false
	}

	return l, true
}

var keyPage = template.Must(template.New("key").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="same-origin"><title>Amass data source key</title>
<style>body{font:16px system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem;color:#1d1d1f}
label{display:block;margin:.8rem 0 .2rem}input{width:100%;padding:.5rem;font:inherit;box-sizing:border-box}
button{margin-top:1.2rem;padding:.6rem 1.2rem;font:inherit}.note{color:#555;font-size:.9rem}</style></head>
<body>{{if .Done}}<h1>Saved</h1><p>The credentials for <b>{{.Source}}</b> were stored in the <b>{{.Set}}</b>
credential set. New enumerations that use the set use them. You can close this page.</p>{{else if .Error}}
<h1>Not saved</h1><p>{{.Error}}</p>{{else}}
<h1>{{.Source}} credentials</h1>
<p class="note">These are stored encrypted in the Amass database, in the <b>{{.Set}}</b> credential set, where every
engine on it can use them, and are not sent to your assistant.</p>
<form method="post" autocomplete="off">
{{range .Fields}}<label for="{{.Name}}">{{.Label}}</label><input id="{{.Name}}" name="{{.Name}}" type="{{.Type}}">
{{end}}<button type="submit">Save</button></form>{{end}}</body></html>`))

// keyField is one credential field on a key page.
type keyField struct{ Name, Label, Type string }

// keyFieldLabels are how a key page names each credential field.
var keyFieldLabels = map[string]keyField{
	"apikey":   {"apikey", "API key", "password"},
	"secret":   {"secret", "Secret", "password"},
	"username": {"username", "Username or account ID", "text"},
	"password": {"password", "Password", "password"},
}

// pageFields are the form fields of a source's credentials.
func pageFields(fields []string) []keyField {
	var out []keyField
	for _, f := range fields {
		if kf, ok := keyFieldLabels[f]; ok {
			out = append(out, kf)
		}
	}
	return out
}

// store keeps the credentials entered on a key page in the database's store.
func (k *KeyLinks) store(l keyLink, form map[string]string) error {
	if k.Store == nil {
		return errors.New("the server has no secrets key")
	}
	stored := 0
	for _, field := range l.fields {
		value := form[field]
		if value == "" {
			continue
		}
		if err := k.Store.Put(l.set, l.source, field, value, "key link"); err != nil {
			return err
		}
		stored++
	}
	if stored == 0 {
		return errors.New("no credentials were entered")
	}
	return nil
}

// ServeHTTP serves the key form and stores what it posts.
func (k *KeyLinks) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
	if !validOrigin(r) {
		http.Error(w, "origin forbidden", http.StatusForbidden)
		return
	}

	id := strings.TrimPrefix(r.URL.Path, keyLinkPrefix)
	page := struct {
		Source, Set, Error string
		Done               bool
		Fields             []keyField
	}{}
	switch r.Method {
	case http.MethodGet:
		l, ok := k.peek(id)
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			page.Error = "This link has expired or was already used. Ask your assistant for a new one."
		}

		page.Source, page.Set, page.Fields = l.source, l.set, pageFields(l.fields)
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}

		l, ok := k.take(id)
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			page.Error = "This link has expired or was already used. Ask your assistant for a new one."
			break
		}

		page.Source, page.Set = l.source, l.set
		form := map[string]string{"apikey": strings.TrimSpace(r.PostForm.Get("apikey")),
			"secret": strings.TrimSpace(r.PostForm.Get("secret")), "username": strings.TrimSpace(r.PostForm.Get("username")),
			"password": r.PostForm.Get("password")}
		if err := k.store(l, form); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			page.Error = fmt.Sprintf("The credentials were not stored: %v. Ask your assistant for a new link.", err)
			break
		}

		page.Done = true
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "use GET or POST", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = keyPage.Execute(w, page)
}
