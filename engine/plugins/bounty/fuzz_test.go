// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package bounty

import (
	"strings"
	"testing"

	amassdns "github.com/owasp-amass/amass/v5/internal/net/dns"
)

// A program's scope is a list its publisher wrote, of anything at all.
// Whatever an entry holds, what is taken from it is a public host name or
// a network no wider than the bounds, never both, and nothing otherwise.
// The seeds run with the other tests, and
// `go test -fuzz=<name>` searches on.
func FuzzParseTarget(f *testing.F) {
	for _, seed := range []string{"www.example.com", "*.example.com", "https://user@api.example.com:8443/v1?x=1#top",
		"198.51.100.0/24", "198.51.100.7", "2001:db8::/32", "10.0.0.0/8", "::/0", "EXAMPLE.COM.", "com.example.app",
		"*.*.example.com", "example", "host.local", "(example.com),", "example.com and its subdomains",
		"https://github.com/example/repo", "://", "@", "*", ""} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		host, prefix, ok := parseTarget(raw)
		switch {
		case !ok && (host != "" || prefix.IsValid()):
			t.Fatalf("an entry that is no target gave %q and %v", host, prefix)
		case ok && (host != "") == prefix.IsValid():
			t.Fatalf("a target that is a name and a network, or neither: %q and %v", host, prefix)
		case ok && host != "" && (amassdns.HostName(host) != host || strings.Contains(host, "*")):
			t.Fatalf("the name %q is no public host name", host)
		case ok && prefix.IsValid() && prefix != prefix.Masked():
			t.Fatalf("a network not by its first address: %v", prefix)
		}
		if ok && prefix.IsValid() && prefix.Bits() != prefix.Addr().BitLen() {
			if (prefix.Addr().Is4() && prefix.Bits() < minIPv4Bits) || (prefix.Addr().Is6() && prefix.Bits() < minIPv6Bits) {
				t.Fatalf("a network wider than the bound: %v", prefix)
			}
		}
	})
}
