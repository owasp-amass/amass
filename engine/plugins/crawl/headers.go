// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// cspNonce is a script or style nonce in a Content-Security-Policy, which
// changes with every answer.
var cspNonce = regexp.MustCompile(`'nonce-[^']*'`)

// keptHeaders returns the response headers to store, so the same server
// behavior gives the same headers: every header but the volatile ones (names
// in lower case), a cookie as its name and attributes without its value or
// Expires, and a CSP nonce as 'nonce'.
func keptHeaders(h map[string][]string, volatile map[string]bool) map[string][]string {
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
			if v = strings.TrimSpace(v); v != "" {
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
	return out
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
