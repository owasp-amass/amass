// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package geofeed

import (
	"net/netip"
	"testing"
)

const sample = `# a made-up geofeed
198.51.100.0/24,US,US-NY,Anytown,
198.51.100.128/25,CA,CA-ON,Othertown,A1A
203.0.113.0/24,GB,,,
not a prefix,FR,,,
2001:db8::/32 , de , , ,
`

// The most specific line within the registered network answers, and a line
// about another network is not taken.
func TestFeedLookup(t *testing.T) {
	f := parseFeed(sample)
	if len(f) != 4 {
		t.Fatalf("%d lines, want 4: %+v", len(f), f)
	}
	within := netip.MustParsePrefix("198.51.100.0/24")
	for addr, want := range map[string]string{"198.51.100.7": "US", "198.51.100.200": "CA"} {
		l, ok := f.lookup(netip.MustParseAddr(addr), within)
		if !ok || l.country != want {
			t.Errorf("%s: %+v %v, want %s", addr, l, ok, want)
		}
	}
	if l, ok := f.lookup(netip.MustParseAddr("198.51.100.200"), within); !ok || l.city != "Othertown" || l.region != "CA-ON" {
		t.Errorf("the line's region and city: %+v", l)
	}
	// the feed's line about another network is not the registered network's
	if _, ok := f.lookup(netip.MustParseAddr("203.0.113.5"), within); ok {
		t.Error("a line outside the registered network was taken")
	}
	if l, ok := f.lookup(netip.MustParseAddr("2001:db8::1"), netip.MustParsePrefix("2001:db8::/32")); !ok ||
		l.country != "DE" {
		t.Errorf("IPv6 line: %+v %v", l, ok)
	}
	// a wider line than the registered network does not speak for it
	if _, ok := f.lookup(netip.MustParseAddr("198.51.100.7"), netip.MustParsePrefix("198.51.100.0/25")); ok {
		t.Error("a line wider than the registered network was taken")
	}
	if _, ok := f.lookup(netip.MustParseAddr("198.51.100.7"), netip.Prefix{}); ok {
		t.Error("a line was taken with no registered network")
	}
}
