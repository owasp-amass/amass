// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package rdap

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/openrdap/rdap"
	"github.com/owasp-amass/amass/v6/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/open-asset-model/general"
	"github.com/owasp-amass/open-asset-model/network"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
)

func ipNetwork() *rdap.IPNetwork {
	return &rdap.IPNetwork{Handle: "NET-192-0-2-0-1", StartAddress: "192.0.2.0", EndAddress: "192.0.2.255",
		Name: "TEST-NET-1", Type: "DIRECT ALLOCATION", Country: "US", ParentHandle: "NET-192-0-0-0-0",
		Port43: "whois.arin.net", Status: []string{"active"},
		Events: []rdap.Event{{Action: "registration", Date: "2010-01-01T00:00:00Z"},
			{Action: "last changed", Date: "2024-06-01T12:00:00Z"}}}
}

func TestNetblockStore(t *testing.T) {
	sess := plugintest.NewSession(t)
	rd := NewRDAP().(*rdapPlugin)
	nb := &netblock{name: "RDAP-Netblock-Handler", plugin: rd}
	block := sess.Asset(t, &network.Netblock{CIDR: netip.MustParsePrefix("192.0.2.0/24"), Type: "IPv4"})
	e := &et.Event{Session: sess}

	rec := nb.store(e, ipNetwork(), block)
	if rec == nil {
		t.Fatal("a complete RDAP response was not stored")
	}

	r, ok := rec.Asset.(*oamreg.IPNetRecord)
	if !ok || r.Handle != "NET-192-0-2-0-1" || r.StartAddress.String() != "192.0.2.0" ||
		r.EndAddress.String() != "192.0.2.255" || r.WhoisServer != "whois.arin.net" ||
		r.CreatedDate == "" || r.UpdatedDate == "" {
		t.Errorf("stored record %+v", rec.Asset)
	}

	ctx := context.Background()
	edges, err := sess.DB().OutgoingEdges(ctx, block, time.Time{}, "registration")
	if err != nil || len(edges) != 1 || edges[0].ToEntity.ID != rec.ID {
		t.Fatalf("registration edge: %v, %v", edges, err)
	}

	tags, err := sess.DB().FindEntityTags(ctx, rec, time.Time{})
	found := false
	for _, tag := range tags {
		if p, ok := tag.Property.(*general.SourceProperty); ok && p.DataSource == rd.source.Name {
			found = true
		}
	}
	if err != nil || !found {
		t.Errorf("the record lacks its RDAP source: %v, %v", tags, err)
	}
}

// A response missing its addresses, or carrying a malformed one, is not
// stored, and does not panic the handler. One with no dates, as some
// registries answer, is stored without them.
func TestNetblockStoreRejectsIncompleteResponses(t *testing.T) {
	sess := plugintest.NewSession(t)
	nb := &netblock{name: "RDAP-Netblock-Handler", plugin: NewRDAP().(*rdapPlugin)}
	block := sess.Asset(t, &network.Netblock{CIDR: netip.MustParsePrefix("192.0.2.0/24"), Type: "IPv4"})
	e := &et.Event{Session: sess}

	badStart := ipNetwork()
	badStart.StartAddress = ""
	badEnd := ipNetwork()
	badEnd.EndAddress = "192.0.2.256"

	for name, resp := range map[string]*rdap.IPNetwork{"no start address": badStart,
		"malformed end address": badEnd} {
		if rec := nb.store(e, resp, block); rec != nil {
			t.Errorf("%s: stored %+v", name, rec.Asset)
		}
	}

	noEvents := ipNetwork()
	noEvents.Events = nil
	rec := nb.store(e, noEvents, block)
	if rec == nil {
		t.Fatal("a response with no dates was not stored")
	}
	if r := rec.Asset.(*oamreg.IPNetRecord); r.CreatedDate != "" || r.UpdatedDate != "" || r.Handle != "NET-192-0-2-0-1" {
		t.Errorf("the record with no dates: %+v", r)
	}
}

func TestGetJSONLink(t *testing.T) {
	rd := NewRDAP().(*rdapPlugin)
	links := []rdap.Link{{Type: "text/html", Href: "https://rdap.example/ip/192.0.2.0.html"},
		{Type: "application/rdap+json", Href: "https://rdap.example/entity/EX-1"}}
	if u := rd.getJSONLink(links); u == nil || u.Raw != "https://rdap.example/entity/EX-1" {
		t.Errorf("getJSONLink = %+v", u)
	}
	if u := rd.getJSONLink(links[:1]); u != nil {
		t.Errorf("a link that is not RDAP JSON was used: %+v", u)
	}
}

// A registry answers a block with the allocation holding it: the record
// keeps the allocation's own range, and every block it holds links to the
// one record.
func TestNetblockStoreKeepsTheRecordsRange(t *testing.T) {
	sess := plugintest.NewSession(t)
	nb := &netblock{name: "RDAP-Netblock-Handler", plugin: NewRDAP().(*rdapPlugin)}
	e := &et.Event{Session: sess}
	wide := ipNetwork()
	wide.StartAddress, wide.EndAddress = "192.0.0.0", "192.0.3.255"

	var recs []string
	for _, cidr := range []string{"192.0.2.0/24", "192.0.1.0/24"} {
		block := sess.Asset(t, &network.Netblock{CIDR: netip.MustParsePrefix(cidr), Type: "IPv4"})
		rec := nb.store(e, wide, block)
		if rec == nil {
			t.Fatalf("%s: the answer was not stored", cidr)
		}
		if r := rec.Asset.(*oamreg.IPNetRecord); r.CIDR.String() != "192.0.0.0/22" {
			t.Errorf("%s: the record's range is %s, want the allocation's", cidr, r.CIDR)
		}
		recs = append(recs, rec.ID)
	}
	if recs[0] != recs[1] {
		t.Errorf("two records for one allocation: %v", recs)
	}
}

func TestRangePrefix(t *testing.T) {
	for _, c := range []struct {
		start, end, want string
	}{
		{"13.35.0.0", "13.35.255.255", "13.35.0.0/16"},
		{"192.0.2.0", "192.0.2.255", "192.0.2.0/24"},
		{"192.0.2.7", "192.0.2.7", "192.0.2.7/32"},
		{"2001:db8::", "2001:db8::ffff:ffff:ffff:ffff:ffff", "2001:db8::/48"},
		{"192.0.2.0", "192.0.3.127", ""},
	} {
		got := ""
		if p, ok := rangePrefix(netip.MustParseAddr(c.start), netip.MustParseAddr(c.end)); ok {
			got = p.String()
		}
		if got != c.want {
			t.Errorf("%s-%s = %q, want %q", c.start, c.end, got, c.want)
		}
	}
}

// A range that is not one prefix is kept as its widest prefix, with its
// start and end, whichever block of the range was asked about.
func TestWidestPrefix(t *testing.T) {
	for _, c := range []struct {
		start, end, want string
	}{
		{"192.0.0.0", "192.0.2.255", "192.0.0.0/23"},
		{"198.51.96.0", "198.51.115.255", "198.51.96.0/20"},
		{"198.51.100.128", "198.51.101.255", "198.51.101.0/24"},
		{"2001:db8::", "2001:db8:2::ffff", "2001:db8::/47"},
		{"192.0.2.9", "192.0.2.1", ""},
		{"192.0.2.0", "2001:db8::", ""},
	} {
		got := ""
		if p, ok := widestPrefix(netip.MustParseAddr(c.start), netip.MustParseAddr(c.end)); ok {
			got = p.String()
		}
		if got != c.want {
			t.Errorf("%s-%s: %q, want %q", c.start, c.end, got, c.want)
		}
	}

	sess := plugintest.NewSession(t)
	nb := &netblock{name: "RDAP-Netblock-Handler", plugin: NewRDAP().(*rdapPlugin)}
	e := &et.Event{Session: sess}
	split := ipNetwork()
	split.StartAddress, split.EndAddress = "192.0.0.0", "192.0.2.255"
	var recs []string
	for _, cidr := range []string{"192.0.2.0/24", "192.0.0.0/24"} {
		block := sess.Asset(t, &network.Netblock{CIDR: netip.MustParsePrefix(cidr), Type: "IPv4"})
		rec := nb.store(e, split, block)
		if rec == nil {
			t.Fatalf("%s: the answer was not stored", cidr)
		}
		r := rec.Asset.(*oamreg.IPNetRecord)
		if r.CIDR.String() != "192.0.0.0/23" || r.StartAddress.String() != "192.0.0.0" ||
			r.EndAddress.String() != "192.0.1.255" {
			t.Errorf("%s: the record is %s from %s to %s", cidr, r.CIDR, r.StartAddress, r.EndAddress)
		}
		recs = append(recs, rec.ID)
	}
	if recs[0] != recs[1] {
		t.Errorf("two records for one allocation: %v", recs)
	}
}
