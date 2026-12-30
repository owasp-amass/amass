// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mmdb

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/owasp-amass/amass/v6/internal/mmdb/mmdbtest"
)

// A database is a file from a data provider: whatever its metadata, its
// tree and its records claim, opening it and asking it for an address
// returns, with an answer or an error, and a network it answers with holds
// the address asked about. The seeds run with the other tests, and
// `go test -fuzz=<name>` searches on.
func FuzzLookup(f *testing.F) {
	entries := []mmdbtest.Entry{
		{Prefix: "198.51.100.0/24", Record: mmdbtest.City("Anytown", "US", 42.1, -75.2)},
		{Prefix: "203.0.113.128/25", Record: mmdbtest.City("Othertown", "CA", 45.5, -73.5)},
	}
	for _, size := range []int{24, 28, 32} {
		db := mmdbtest.Build(4, size, entries, nil)
		f.Add(db)
		f.Add(db[:len(db)-7])
		six := mmdbtest.Build(6, size, append(entries, mmdbtest.Entry{Prefix: "2001:db8:1::/48",
			Record: mmdbtest.City("Elsewhere", "GB", 51.5, -0.1)}), nil)
		f.Add(six)
		f.Add(six[len(six)/2:])
	}
	f.Add(marker)
	f.Add(append(append([]byte{}, marker...), 0xe1, 0x4a, 'n', 'o', 'd', 'e', '_', 'c', 'o', 'u', 'n', 't', 0xc1, 0x01))
	f.Add([]byte{})

	addrs := []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("203.0.113.200"),
		netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8:1::7"), netip.MustParseAddr("::ffff:198.51.100.7"),
		netip.MustParseAddr("::"), netip.MustParseAddr("255.255.255.255")}

	f.Fuzz(func(t *testing.T, db []byte) {
		r, err := New(bytes.NewReader(db), int64(len(db)))
		if err != nil {
			return
		}
		for _, addr := range addrs {
			_, network, found, err := r.Lookup(addr)
			if err != nil || !found {
				continue
			}
			if !network.IsValid() || !network.Contains(addr.Unmap()) {
				t.Fatalf("%v was answered with the network %v", addr, network)
			}
		}
	})
}
