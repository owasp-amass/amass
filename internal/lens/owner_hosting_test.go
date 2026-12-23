// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// An address in a cloud provider's published ranges with no registration on
// record is held by the provider; a name hosted there is not its. A name's
// hosts are the holder of the address space it resolves into and the
// network announcing it, and an asset with no owner says which
// registration would name one.
func TestOwnersAndHosting(t *testing.T) {
	g := ownerTestGraph()
	add := func(id, typ, key string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: key, Content: content}
	}
	link := func(from, label, to, typ string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: typ})
	}
	add("cloud", "Organization", "cloud", map[string]any{"name": "Example Cloud"})
	add("nb2", "Netblock", "198.51.100.0/24", map[string]any{"cidr": "198.51.100.0/24"})
	add("ip3", "IPAddress", "198.51.100.7", map[string]any{"address": "198.51.100.7"})
	link("nb2", "contains", "ip3", "SimpleRelation")
	link("nb2", "provider", "cloud", "SimpleRelation")
	add("as1", "AutonomousSystem", "64500", map[string]any{"number": 64500})
	add("asrec", "AutnumRecord", "AS64500", map[string]any{"number": 64500, "handle": "AS64500"})
	add("cr3", "ContactRecord", "cr3", map[string]any{"discovered_at": "rdap"})
	add("netco", "Organization", "netco", map[string]any{"name": "Example Networks"})
	link("as1", "announces", "nb2", "SimpleRelation")
	link("as1", "registration", "asrec", "SimpleRelation")
	link("asrec", "registrant_contact", "cr3", "SimpleRelation")
	link("cr3", "organization", "netco", "SimpleRelation")
	add("fq", "FQDN", "app.vendor.example", map[string]any{"name": "app.vendor.example"})
	link("fq", "dns_record", "ip3", "BasicDNSRelation")
	add("svc", "Service", "svc", map[string]any{"unique_id": "svc"})
	link("ip3", "port", "svc", "PortRelation")
	add("ip4", "IPAddress", "203.0.113.9", map[string]any{"address": "203.0.113.9"})
	add("as2", "AutonomousSystem", "64501", map[string]any{"number": 64501})
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	ctx := context.Background()

	owners, err := OwnersOf(ctx, g, catalog, []graph.Asset{g.Assets["ip3"], g.Assets["ip1"], g.Assets["fq"]},
		LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if o := owners["ip3"]; len(o.Owners) != 1 || o.Owners[0].Org.ID != "cloud" ||
		o.Owners[0].Basis != BasisProviderRange || len(o.Owners[0].Path) != 2 {
		t.Errorf("ip3 = %+v, want the cloud provider, by its ranges", o)
	}
	if o := owners["ip1"]; len(o.Owners) != 1 || o.Owners[0].Org.ID != "acme" || o.Owners[0].Basis != "" {
		t.Errorf("ip1 = %+v, want acme by its registration", o)
	}
	if o := owners["fq"]; len(o.Owners) != 0 {
		t.Errorf("a name hosted in the cloud is owned by the provider: %+v", o)
	}

	role := func(h Hosting, org, role string) bool {
		return slices.ContainsFunc(h.Hosts, func(x AssetHost) bool { return x.Org.ID == org && x.Role == role })
	}
	h := HostingOf(ctx, g, catalog, g.Assets["fq"], owners["fq"])
	if !role(h, "cloud", "cloud provider") || !role(h, "netco", "network") {
		t.Errorf("hosts of the name = %+v", h.Hosts)
	}
	if h.Lookup == nil || h.Lookup.Kind != LookupDomain || h.Lookup.Value != "vendor.example" ||
		!strings.Contains(h.Missing, "vendor.example") {
		t.Errorf("the name's missing owner = %q, %+v", h.Missing, h.Lookup)
	}
	if h := HostingOf(ctx, g, catalog, g.Assets["svc"], Ownership{}); !role(h, "cloud", "cloud provider") {
		t.Errorf("hosts of the service = %+v", h.Hosts)
	}
	if h := HostingOf(ctx, g, catalog, g.Assets["ip4"], Ownership{}); h.Lookup == nil ||
		h.Lookup.Kind != LookupNetblock || h.Lookup.Value != "203.0.113.9" {
		t.Errorf("an address in no block = %+v", h)
	}
	if h := HostingOf(ctx, g, catalog, g.Assets["as2"], Ownership{}); h.Lookup == nil ||
		h.Lookup.Kind != LookupASN || h.Lookup.Value != "64501" {
		t.Errorf("an AS with no registration = %+v", h)
	}
	if h := HostingOf(ctx, g, catalog, g.Assets["acme"], Ownership{Self: true}); len(h.Hosts) != 0 ||
		h.Lookup != nil {
		t.Errorf("an organization's hosting = %+v", h)
	}
}

// A block stored as routed, inside an allocation whose registration is on
// record, has the allocation's owner, and so do the addresses in it.
func TestOwnersOfCoveringBlock(t *testing.T) {
	g := graphtest.PlannedGraph{FakeGraph: ownerTestGraph()}
	add := func(id, typ string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: content}
	}
	link := func(from, label, to string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: "SimpleRelation"})
	}
	add("wide", "Netblock", map[string]any{"cidr": "198.51.0.0/16"})
	add("wrec", "IPNetRecord", map[string]any{"cidr": "198.51.0.0/16"})
	add("wcr", "ContactRecord", map[string]any{"discovered_at": "rdap"})
	add("vendor", "Organization", map[string]any{"name": "Example Vendor"})
	link("wide", "registration", "wrec")
	link("wrec", "registrant_contact", "wcr")
	link("wcr", "organization", "vendor")
	add("routed", "Netblock", map[string]any{"cidr": "198.51.100.0/24"})
	add("ipv", "IPAddress", map[string]any{"address": "198.51.100.20"})
	link("routed", "contains", "ipv")
	add("stray", "IPAddress", map[string]any{"address": "203.0.113.50"})
	// a customer's block: its own registration names nobody
	add("cust", "Netblock", map[string]any{"cidr": "198.51.101.0/24"})
	add("crec", "IPNetRecord", map[string]any{"cidr": "198.51.101.0/24"})
	add("ipc", "IPAddress", map[string]any{"address": "198.51.101.9"})
	link("cust", "contains", "ipc")
	link("cust", "registration", "crec")
	// a block the registry has not answered about yet
	add("fresh", "Netblock", map[string]any{"cidr": "198.51.102.0/24"})
	g.EvidenceByID = map[string][]graph.Evidence{
		"routed": {graphtest.SimpleProp("last_monitored", "RDAP")},
		"cust":   {graphtest.SimpleProp("last_monitored", "RDAP")},
	}
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}

	owners, err := OwnersOf(context.Background(), g, catalog,
		[]graph.Asset{g.Assets["ipv"], g.Assets["routed"], g.Assets["stray"], g.Assets["ip1"]}, LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"ipv", "routed"} {
		o := owners[id]
		if len(o.Owners) != 1 || o.Owners[0].Org.ID != "vendor" || o.Owners[0].Basis != BasisCoveringBlock ||
			len(o.Owners[0].Path) == 0 || o.Owners[0].Path[0].Label != "inside" ||
			o.Owners[0].Path[0].ToID != "wide" {
			t.Errorf("%s = %+v, want the vendor, by the block holding it", id, o)
		}
	}
	if o := owners["stray"]; len(o.Owners) != 0 {
		t.Errorf("an address in no stored block = %+v", o)
	}
	if o := owners["ip1"]; len(o.Owners) != 1 || o.Owners[0].Org.ID != "acme" || o.Owners[0].Basis != "" {
		t.Errorf("an address with its own registration = %+v", o)
	}

	// a narrower record naming nobody, or one not yet asked for, borrows no
	// owner: the wider block's holder is shown holding the space
	ctx := context.Background()
	more, err := OwnersOf(ctx, g, catalog, []graph.Asset{g.Assets["ipc"], g.Assets["fresh"]}, LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"ipc": "names no organization", "fresh": "not been looked up"} {
		if o := more[id]; len(o.Owners) != 0 {
			t.Errorf("%s borrowed an owner: %+v", id, o)
		}
		h := HostingOf(ctx, g, catalog, g.Assets[id], more[id])
		if !strings.Contains(h.Missing, want) ||
			!slices.ContainsFunc(h.Hosts, func(x AssetHost) bool {
				return x.Org.ID == "vendor" && x.Role == "address space" && strings.HasPrefix(x.Via, "198.51.0.0/16")
			}) {
			t.Errorf("%s hosting = %+v, want the vendor holding the space and %q", id, h, want)
		}
	}
	if h := HostingOf(ctx, g, catalog, g.Assets["fresh"], more["fresh"]); h.Lookup == nil ||
		h.Lookup.Value != "198.51.102.0/24" {
		t.Errorf("the lookup for a block not yet asked for = %+v", h.Lookup)
	}
}
