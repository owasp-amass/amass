// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mtasts

import (
	"strings"
	"testing"
)

// An MTA-STS policy is what a web server sent: it is read only when it
// says it is one and names a mode, and every mail server pattern kept is
// one line's, in lower case. The seeds run with the other tests, and
// `go test -fuzz=<name>` searches on.
func FuzzParseSTSPolicy(f *testing.F) {
	f.Add("version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmx: *.example.net\r\nmax_age: 604800\r\n")
	f.Add("Version : stsv1\nMODE: Testing\nmx:\nmx: MAIL.EXAMPLE.COM\n")
	f.Add("version: STSv2\nmode: enforce\n")
	f.Add("version: STSv1\n")
	f.Add("mode: none\nversion: STSv1\nversion: other\n")
	f.Add(":\n::\nmx\n")
	f.Add("version: STSv1\nmode: enforce\n" + strings.Repeat("mx: mail.example.com\n", maxMX+9))
	f.Add("")

	f.Fuzz(func(t *testing.T, body string) {
		p := ParseSTSPolicy(body)
		if p == nil {
			return
		}
		if p.Mode == "" || p.Mode != strings.ToLower(p.Mode) {
			t.Fatalf("a policy with the mode %q", p.Mode)
		}
		for _, v := range append([]string{p.Mode, p.MaxAge}, p.MX...) {
			if strings.ContainsAny(v, "\r\n") || v != strings.TrimSpace(v) {
				t.Fatalf("a value was not read alone: %q", v)
			}
		}
		if len(p.MX) > maxMX {
			t.Fatalf("%d mail server patterns, past the bound of %d", len(p.MX), maxMX)
		}
		for _, mx := range p.MX {
			if mx == "" || mx != strings.ToLower(mx) {
				t.Fatalf("a mail server pattern as %q", mx)
			}
		}
	})
}
