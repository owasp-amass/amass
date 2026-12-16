// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
)

// providerRanges stands for a provider's published ranges: 198.51.100.0/24
// in one region and 2001:db8:1::/48 in another.
func providerRanges(a netip.Addr) (string, bool) {
	switch {
	case netip.MustParsePrefix("198.51.100.0/24").Contains(a):
		return "us-east-1 EC2", true
	case netip.MustParsePrefix("2001:db8:1::/48").Contains(a):
		return "eu-west-1 EC2", true
	}
	return "", false
}

// A name that points at a provider address the account does not hold is
// dangling; one at an address the account holds, or in a prefix it holds,
// or outside the provider's ranges, is not.
func TestDangling(t *testing.T) {
	account, err := AddressInventory([]string{"198.51.100.7"}, []string{"198.51.100.64/28"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	held := Held{Items: []Item{
		{Kind: Name, Key: "www.acme.example", Addresses: []string{"198.51.100.7"}, LastSeen: now},
		{Kind: Name, Key: "old.acme.example", Addresses: []string{"198.51.100.9"}, LastSeen: now},
		{Kind: Name, Key: "legacy.acme.example", Addresses: []string{"198.51.100.9"}, LastSeen: now},
		{Kind: Name, Key: "pool.acme.example", Addresses: []string{"198.51.100.70"}, LastSeen: now},
		{Kind: Name, Key: "v6.acme.example", Addresses: []string{"2001:db8:1::5"}, LastSeen: now},
		{Kind: Name, Key: "office.acme.example", Addresses: []string{"203.0.113.5"}, LastSeen: now},
		{Kind: Name, Key: "gone.acme.example", Addresses: []string{"198.51.100.99"}, LastSeen: now.AddDate(0, -3, 0)},
		{Kind: Address, Key: "198.51.100.9", Type: "IPAddress", ID: "ip-9", Derived: true},
	}}
	got := Dangling(account, held, providerRanges, Options{Since: now.AddDate(0, -1, 0)})
	var lines []string
	for _, d := range got {
		if d.Difference != export.DifferenceUnknown || d.Reason != export.ReasonDangling || d.Kind != "address" {
			t.Errorf("%+v", d)
		}
		lines = append(lines, d.Asset+" | "+d.Amass+" | "+d.Inventory+" | "+d.AssetID)
	}
	want := "198.51.100.9 | legacy.acme.example old.acme.example | not held; in the provider's ranges us-east-1 EC2 | ip-9\n" +
		"2001:db8:1::5 | v6.acme.example | not held; in the provider's ranges eu-west-1 EC2 | "
	if strings.Join(lines, "\n") != want {
		t.Errorf("dangling\n%s\nwant\n%s", strings.Join(lines, "\n"), want)
	}

	// a file is not an account, and no ranges is no check
	file := account
	file.Owned = false
	if len(Dangling(file, held, providerRanges, Options{})) != 0 || len(Dangling(account, held, nil, Options{})) != 0 {
		t.Error("a check was made without an account or without ranges")
	}
}
