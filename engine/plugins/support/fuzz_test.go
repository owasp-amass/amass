// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// Response headers are whatever a server sent. The fuzz test holds what is
// kept of them to the limits and to never keeping a cookie's value; the
// seeds run with the other tests, and `go test -fuzz=FuzzKeptHeaders`
// searches on.
func FuzzKeptHeaders(f *testing.F) {
	f.Add("Set-Cookie", "sid=s3cr3tvalue; Path=/; Expires=Tue, 01 Dec 2026 22:00:00 GMT; Secure", "csrf=zz")
	f.Add("set-cookie", "=novalue", "novalue")
	f.Add("Content-Security-Policy", "script-src 'nonce-r4nd0m'", "default-src 'self'")
	f.Add("X-Long", strings.Repeat("café", 64), "\xff\xfe")
	f.Add("date", "Mon, 30 Nov 2026 22:00:00 GMT", "")
	f.Add("", "", "")
	f.Fuzz(func(t *testing.T, name, first, second string) {
		lim := semantics.CrawlerRules{MaxHeaders: 2, MaxHeaderValues: 2, MaxHeaderValue: 32}
		in := map[string][]string{name: {first, second, first}, "X-Other": {"a"}, "X-Third": {"b"}, "X-Fourth": {"c"}}

		out := KeptHeaders(in, map[string]bool{"date": true}, lim)
		if len(out) > lim.MaxHeaders {
			t.Errorf("%d headers, more than the limit of %d", len(out), lim.MaxHeaders)
		}
		for header, values := range out {
			if len(values) == 0 || len(values) > lim.MaxHeaderValues {
				t.Errorf("%s: %d values, outside the limit of %d", header, len(values), lim.MaxHeaderValues)
			}
			if strings.ToLower(header) == "date" {
				t.Error("a header that changes with every answer was kept")
			}
			for _, v := range values {
				if v == "" || len(v) > lim.MaxHeaderValue || strings.TrimSpace(v) != v {
					t.Errorf("%s: %q was kept", header, v)
				}
			}
		}

		// what is kept of a cookie is its name and attributes, never its
		// value, whatever follows it
		const secret = "v4lu3-0f-th3-c00k13"
		shape := cookieShape("sid=" + secret + "; " + first)
		if !strings.HasPrefix(shape, "sid") || (!strings.Contains(first, secret) && strings.Contains(shape, secret)) {
			t.Errorf("a cookie followed by %q was kept as %q", first, shape)
		}

		// a cut value is the start of the value, and still text when the
		// value was
		for _, n := range []int{0, 1, 7, 32} {
			cut := Clip(first, n)
			if !strings.HasPrefix(first, cut) || (n > 0 && len(cut) > n) || (utf8.ValidString(first) && !utf8.ValidString(cut)) {
				t.Errorf("Clip(%q, %d) = %q", first, n, cut)
			}
		}
	})
}
