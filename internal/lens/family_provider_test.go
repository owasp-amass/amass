// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// A network a CDN publishes in its range feed (Netblock --provider-->
// Organization) is the CDN's, though no registration is stored for it: it
// is not the family's, and the CDN is not a member.
func TestFamilyNetworkFromTheProviderFeed(t *testing.T) {
	g := servedFamily("Cloudflare, Inc.")
	// the same network with no registration stored, only the feed's word
	var links []graph.Relation
	for _, l := range g.Links {
		if l.FromID != "nb" || l.Label != "registration" {
			links = append(links, l)
		}
	}
	g.Links = append(links, graph.Relation{ID: "feed", FromID: "nb", ToID: "host", Label: "provider",
		Type: "SimpleRelation"})

	r, err := FindOrganizationFamily(context.Background(), g, g.Assets["acme.example"])
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range r.Members {
		if m.Organization.ID == "host" {
			t.Errorf("the CDN is a member: %+v", m)
		}
	}
	found := false
	for _, n := range r.Networks {
		if n.CIDR == "203.0.113.0/24" {
			found = true
			if n.Dedicated || n.HolderID != "host" {
				t.Errorf("network = %+v, want the CDN's, not the family's", n)
			}
		}
	}
	if !found {
		t.Errorf("networks = %+v", r.Networks)
	}
}

// A second network the institution holds is listed as its own, though it
// serves too few of the names to be classified; another party's is not.
func TestFamilyListsItsSmallNetworks(t *testing.T) {
	g := servedFamily("acme hosting cooperative")
	add := func(id, typ string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: content}
	}
	link := func(from, label, to string, content map[string]any) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to, Label: label,
			Type: "SimpleRelation", Content: content})
	}
	add("cr-out", "ContactRecord", nil)
	add("outside", "Organization", map[string]any{"name": "example telecom"})
	link("cr-out", "organization", "outside", nil)
	for name, n := range map[string]struct{ block, cidr, ip, contact string }{
		"lab.acme.example":  {"nb-own", "198.51.100.0/24", "198.51.100.7", "cr-host"},
		"list.acme.example": {"nb-out", "192.0.2.0/24", "192.0.2.7", "cr-out"},
	} {
		add(n.block, "Netblock", map[string]any{"cidr": n.cidr})
		add("rec-"+n.block, "IPNetRecord", map[string]any{"cidr": n.cidr})
		add(n.ip, "IPAddress", map[string]any{"address": n.ip})
		add(name, "FQDN", map[string]any{"name": name})
		link("acme.example", "node", name, nil)
		link(name, "dns_record", n.ip, map[string]any{"header": map[string]any{"rr_type": 1}})
		link(n.block, "contains", n.ip, nil)
		link(n.block, "registration", "rec-"+n.block, nil)
		link("rec-"+n.block, "registrant_contact", n.contact, nil)
	}

	r, err := FindOrganizationFamily(context.Background(), g, g.Assets["acme.example"])
	if err != nil {
		t.Fatal(err)
	}
	var small *FamilyNetwork
	for i, n := range r.Networks {
		switch n.CIDR {
		case "198.51.100.0/24":
			small = &r.Networks[i]
		case "192.0.2.0/24":
			t.Errorf("another party's network is listed: %+v", n)
		}
	}
	if small == nil || !small.Dedicated || small.HolderID != "host" || small.Names != 1 || small.Share != 1 {
		t.Errorf("the institution's second network = %+v", small)
	}
}
