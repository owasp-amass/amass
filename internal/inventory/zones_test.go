// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"sort"
	"strings"
	"testing"
)

// A zone is a domain, every name a record is published under a name, and
// only an address record that is published gives its name an address.
func TestZoneInventory(t *testing.T) {
	f, err := ZoneInventory([]string{"acme.example"}, []Record{
		{Name: "acme.example", Type: "MX", Value: "mail.example"},
		{Name: "www.acme.example", Type: "A", Value: "198.51.100.7"},
		{Name: "www.acme.example", Type: "AAAA", Value: "2001:db8::7"},
		{Name: "cdn.acme.example", Type: "A", Value: "192.0.2.9", Hidden: true},
		{Name: "docs.acme.example", Type: "CNAME", Value: "owasp.org"},
		{Name: "*.acme.example", Type: "A", Value: "198.51.100.9"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range f.Items {
		got = append(got, string(it.Kind)+" "+it.Key+" "+strings.Join(it.Addresses, ","))
	}
	sort.Strings(got)
	want := []string{
		"address 198.51.100.7 ", "address 198.51.100.9 ", "address 2001:db8::7 ",
		"domain acme.example ",
		"name acme.example ", "name cdn.acme.example ", "name docs.acme.example ",
		"name www.acme.example 198.51.100.7,2001:db8::7",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("items\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, it := range f.Items {
		if it.Key == "owasp.org" || it.Key == "mail.example" || it.Key == "192.0.2.9" {
			t.Errorf("%s is another party's, or not published", it.Key)
		}
	}
	if empty, err := ZoneInventory(nil, nil); err != nil || len(empty.Items) != 0 {
		t.Errorf("an empty account: %+v %v", empty, err)
	}
}

func TestAddressInventory(t *testing.T) {
	f, err := AddressInventory([]string{"198.51.100.40", "2001:db8::42", "198.51.100.40"}, []string{"203.0.113.0/28"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range f.Items {
		got = append(got, string(it.Kind)+" "+it.Key)
	}
	if strings.Join(got, ",") != "address 198.51.100.40,address 2001:db8::42,network 203.0.113.0/28" {
		t.Errorf("%v", got)
	}
	if empty, err := AddressInventory(nil, nil); err != nil || len(empty.Items) != 0 {
		t.Errorf("an empty account: %+v %v", empty, err)
	}
}

// An address an account lists is the subject's wherever it is: one
// outside the subject's networks that Amass does not hold is not seen,
// where a file's would be outside the subject.
func TestOwnedAddressesAreNeverOutside(t *testing.T) {
	held := Held{Domains: []string{"acme.example"}, Networks: nil}
	f, err := AddressInventory([]string{"198.51.100.40"}, []string{"192.0.2.0/28"})
	if err != nil || !f.Owned {
		t.Fatalf("%v owned=%v", err, f.Owned)
	}
	diffs, sum := Reconcile(f, held, Options{})
	if sum.Outside != 0 || len(diffs) != 2 {
		t.Errorf("an account's addresses: %d outside, %d differences", sum.Outside, len(diffs))
	}
	f.Owned = false
	if _, sum := Reconcile(f, held, Options{}); sum.Outside != 2 {
		t.Errorf("a file's addresses: %d outside", sum.Outside)
	}
}
