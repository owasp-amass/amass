// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// cspNonce is a script or style nonce in a Content-Security-Policy, which
// changes with every answer.
var cspNonce = regexp.MustCompile(`'nonce-[^']*'`)

// KeptHeaders returns the response headers to store, so the same server
// behavior gives the same headers: every header but the volatile ones (names
// in lower case), a cookie as its name and attributes without its value or
// Expires, and a CSP nonce as 'nonce'. The server decides how many headers
// it sends and how long they are, so they are kept within lim: at most
// MaxHeaders headers (the first by name), MaxHeaderValues values of each and
// MaxHeaderValue bytes of each value.
func KeptHeaders(h map[string][]string, volatile map[string]bool, lim semantics.CrawlerRules) map[string][]string {
	out := map[string][]string{}
	for name, values := range h {
		canon := http.CanonicalHeaderKey(name)
		if volatile[strings.ToLower(canon)] {
			continue
		}

		var kept []string
		for _, v := range values {
			switch canon {
			case "Set-Cookie":
				v = cookieShape(v)
			case "Content-Security-Policy", "Content-Security-Policy-Report-Only":
				v = cspNonce.ReplaceAllString(v, "'nonce'")
			}
			// a cut may end at a space
			if v = strings.TrimSpace(Clip(strings.TrimSpace(v), lim.MaxHeaderValue)); v != "" {
				kept = append(kept, v)
			}
		}
		if canon == "Set-Cookie" {
			// cookies may come in any order
			slices.Sort(kept)
		}
		if len(kept) > 0 {
			out[canon] = append(out[canon], kept...)
		}
	}

	names := make([]string, 0, len(out))
	for name, values := range out {
		names = append(names, name)
		if lim.MaxHeaderValues > 0 && len(values) > lim.MaxHeaderValues {
			out[name] = values[:lim.MaxHeaderValues]
		}
	}
	if lim.MaxHeaders > 0 && len(names) > lim.MaxHeaders {
		slices.Sort(names)
		for _, name := range names[lim.MaxHeaders:] {
			delete(out, name)
		}
	}
	return out
}

// Clip returns s cut to at most n bytes, at a character boundary; n of zero
// or less sets no limit.
func Clip(s string, n int) string {
	if n <= 0 || len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// cookieShape returns a Set-Cookie value as its cookie's name and attributes
// (Path, Domain, Secure, HttpOnly, SameSite, Max-Age), without its value or
// Expires, or "".
func cookieShape(v string) string {
	parts := strings.Split(v, ";")
	name, _, ok := strings.Cut(strings.TrimSpace(parts[0]), "=")
	if name = strings.TrimSpace(name); !ok || name == "" {
		return ""
	}

	out := []string{name}
	for _, p := range parts[1:] {
		p = strings.TrimSpace(p)
		k, _, _ := strings.Cut(p, "=")
		if p != "" && !strings.EqualFold(strings.TrimSpace(k), "expires") {
			out = append(out, p)
		}
	}
	return strings.Join(out, "; ")
}
