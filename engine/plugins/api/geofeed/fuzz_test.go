// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package geofeed

import (
	"strings"
	"testing"
)

// A geofeed is a file a network's holder publishes: every line kept names
// a network, by its first address, and no line is kept for a network the
// file does not name. The seeds run with the other tests, and
// `go test -fuzz=<name>` searches on.
func FuzzParseFeed(f *testing.F) {
	f.Add("# a comment\n198.51.100.0/24,US,US-NY,Utica,13502\n2001:db8::/32,de,,Berlin\n")
	f.Add("198.51.100.77/24 , us\n\n203.0.113.0/33,US\nnot a prefix,US\n,,,,\n")
	f.Add("198.51.100.0/24")
	f.Add(strings.Repeat("x", 70000) + "\n198.51.100.0/24,US\n")
	f.Add("")

	f.Fuzz(func(t *testing.T, body string) {
		lines := parseFeed(body)
		if len(lines) > strings.Count(body, "\n")+1 {
			t.Fatalf("%d lines kept of a file with fewer", len(lines))
		}
		for _, l := range lines {
			if !l.prefix.IsValid() || l.prefix != l.prefix.Masked() {
				t.Fatalf("a line for %v, which names no network", l.prefix)
			}
			if l.country != strings.ToUpper(l.country) {
				t.Fatalf("a country as written: %q", l.country)
			}
			for _, v := range []string{l.country, l.region, l.city} {
				if strings.ContainsAny(v, ",\n") || v != strings.TrimSpace(v) {
					t.Fatalf("a field was not read alone: %q", v)
				}
			}
			// an IPv4 address written as an IPv6 one is looked up as IPv4
			if _, ok := lines.lookup(l.prefix.Addr(), l.prefix); !ok && !l.prefix.Addr().Is4In6() {
				t.Fatalf("the network %v of a kept line is not found", l.prefix)
			}
		}
	})
}
