// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"encoding/json"
	"slices"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/graph"
)

// httpAnswer is one HTTP answer as the lenses read it: the answer the HTTP
// probe stored on a web service (its attributes) or one the crawler stored
// on a URL (an http_response). Every lens reads an answer's headers and
// cookies through it, whichever collector stored the answer.
type httpAnswer struct {
	// Status is the answer's status code, or 0 for a web service's answer,
	// whose status is not stored.
	Status int
	// Header holds the response headers by lower-case name, Set-Cookie
	// among them.
	Header map[string][]string
}

// answerCookie is what one Set-Cookie says of its cookie. A crawled answer
// keeps a cookie's name without its value ("sid; Path=/"), a probed one
// with it ("sid=abc; Path=/").
type answerCookie struct {
	Name     string
	Secure   bool
	HTTPOnly bool
}

// newHTTPAnswer returns an answer with headers keyed by lower-case name.
func newHTTPAnswer(status int, headers map[string][]string) httpAnswer {
	a := httpAnswer{Status: status, Header: make(map[string][]string, len(headers))}
	for k, v := range headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		a.Header[lk] = append(a.Header[lk], v...)
	}
	return a
}

// serviceAnswer reads the answer the HTTP probe stored on a web service: its
// headers, kept in the service's attributes.
func serviceAnswer(svc graph.Asset) httpAnswer {
	var raw map[string][]string
	if data, err := json.Marshal(ContentValue(svc, "attributes")); err == nil {
		_ = json.Unmarshal(data, &raw)
	}
	return newHTTPAnswer(0, raw)
}

// responseAnswer reads one stored http_response (evidence of the kind
// httpResponseKind), and reports false for any other evidence or an answer
// with no status.
func responseAnswer(ev graph.Evidence) (httpAnswer, bool) {
	if ev.Kind != httpResponseKind {
		return httpAnswer{}, false
	}
	data, err := json.Marshal(ev.Property)
	if err != nil {
		return httpAnswer{}, false
	}
	var p struct {
		Status  int                 `json:"status_code"`
		Headers map[string][]string `json:"headers"`
	}
	if json.Unmarshal(data, &p) != nil || p.Status == 0 {
		return httpAnswer{}, false
	}
	return newHTTPAnswer(p.Status, p.Headers), true
}

// joined returns the answer's headers other than Set-Cookie, each one's
// values joined and lowercased, as the hardening checks read them.
func (a httpAnswer) joined() map[string]string {
	h := make(map[string]string, len(a.Header))
	for k, v := range a.Header {
		if k != "set-cookie" {
			h[k] = strings.ToLower(strings.TrimSpace(strings.Join(v, " ")))
		}
	}
	return h
}

// cookies returns the cookies the answer sets, in the order it sets them; a
// Set-Cookie with no name is skipped.
func (a httpAnswer) cookies() []answerCookie {
	var out []answerCookie
	for _, v := range a.Header["set-cookie"] {
		parts := strings.Split(v, ";")
		name, _, _ := strings.Cut(parts[0], "=")
		c := answerCookie{Name: strings.TrimSpace(name)}
		if c.Name == "" {
			continue
		}
		for _, p := range parts[1:] {
			switch strings.ToLower(strings.TrimSpace(p)) {
			case "secure":
				c.Secure = true
			case "httponly":
				c.HTTPOnly = true
			}
		}
		out = append(out, c)
	}
	return out
}

// insecureCookie reports whether the answer sets a cookie without the
// Secure or HttpOnly flag.
func (a httpAnswer) insecureCookie() bool {
	return slices.ContainsFunc(a.cookies(), func(c answerCookie) bool { return !c.Secure || !c.HTTPOnly })
}

// named returns "header: value" for the answer's headers whose names are in
// names (lower case), sorted.
func (a httpAnswer) named(names []string) []string {
	var out []string
	for k, values := range a.Header {
		if !slices.Contains(names, k) {
			continue
		}
		for _, v := range values {
			if v = strings.TrimSpace(v); v != "" {
				graph.AddUnique(&out, k+": "+v)
			}
		}
	}
	sort.Strings(out)
	return out
}
