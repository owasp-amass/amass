// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// networkFixture adds to the vendor fixture a name resolving to an address
// of the university's space that no netblock is stored for, and a second
// registered netblock none of its names use.
func networkFixture() graphtest.VendorGraph {
	g := graphtest.VendorFixture()
	add := func(id, typ, key string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: key, Content: content}
	}
	link := func(from, label, to string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: "SimpleRelation"})
	}

	add("mail.owasp.org", "FQDN", "mail.owasp.org", map[string]any{"name": "mail.owasp.org"})
	add("ip-loose", "IPAddress", "203.0.113.99", map[string]any{"address": "203.0.113.99"})
	link("owasp.org", "node", "mail.owasp.org")
	g.Links = append(g.Links, graph.Relation{ID: "mail-a", FromID: "mail.owasp.org", ToID: "ip-loose",
		Label: "dns_record", Type: "BasicDNSRelation"})

	// Names hosted through aliases: one to a provider name with a stored
	// address, one to a provider name with none.
	cname := func(from, to string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-cname", FromID: from, ToID: to, Label: "dns_record",
			Type: "BasicDNSRelation", Content: map[string]any{"header": map[string]any{"rr_type": 5}}})
	}
	for _, n := range []string{"cdn.owasp.org", "d1.cloudfront.net", "shop.owasp.org", "owasp.myshopify.com"} {
		add(n, "FQDN", n, map[string]any{"name": n})
	}
	link("owasp.org", "node", "cdn.owasp.org")
	link("owasp.org", "node", "shop.owasp.org")
	cname("cdn.owasp.org", "d1.cloudfront.net")
	cname("shop.owasp.org", "owasp.myshopify.com")
	add("ip-aws", "IPAddress", "13.32.1.1", map[string]any{"address": "13.32.1.1"})
	add("ip-aws2", "IPAddress", "13.32.1.2", map[string]any{"address": "13.32.1.2"})
	add("nb-aws", "Netblock", "13.32.0.0/15", map[string]any{"cidr": "13.32.0.0/15"})
	add("as-aws", "AutonomousSystem", "16509", map[string]any{"number": 16509})
	add("autnum-aws", "AutnumRecord", "AS16509", map[string]any{"handle": "AS16509", "name": "AMAZON-02"})
	for _, ip := range []string{"ip-aws", "ip-aws2"} {
		g.Links = append(g.Links, graph.Relation{ID: "cf-" + ip, FromID: "d1.cloudfront.net", ToID: ip,
			Label: "dns_record", Type: "BasicDNSRelation", Content: map[string]any{
				"header": map[string]any{"rr_type": 1},
			}})
		link("nb-aws", "contains", ip)
	}
	link("as-aws", "announces", "nb-aws")
	link("as-aws", "registration", "autnum-aws")

	// A partner's name on an address in the university's space, by an
	// address record and by a pointer record.
	add("ip-tenant", "IPAddress", "203.0.113.55", map[string]any{"address": "203.0.113.55"})
	link("nb-own", "contains", "ip-tenant")
	for _, n := range []string{"portal.partner-co.com", "mail.partner-co.com"} {
		add(n, "FQDN", n, map[string]any{"name": n})
	}
	g.Links = append(g.Links, graph.Relation{ID: "tenant-a", FromID: "portal.partner-co.com", ToID: "ip-tenant",
		Label: "dns_record", Type: "BasicDNSRelation", Content: map[string]any{"header": map[string]any{"rr_type": 1}}})
	link("ip-tenant", "ptr_record", "mail.partner-co.com")

	add("nb-spare", "Netblock", "2620:0:2810::/48", map[string]any{"cidr": "2620:0:2810::/48"})
	add("ipnet-spare", "IPNetRecord", "2620:0:2810::/48", map[string]any{"name": "OWASP-V6"})
	link("nb-spare", "registration", "ipnet-spare")
	link("ipnet-spare", "registrant_contact", "cr-owasp")
	return g
}

func TestFindNetworkInfrastructure(t *testing.T) {
	g := networkFixture()
	r, err := FindNetworkInfrastructure(context.Background(), g,
		graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Networks) != 2 || r.Networks[0].CIDR != "203.0.113.0/24" || r.Networks[0].Names != 2 ||
		r.Networks[0].Addresses != 2 || strings.Join(r.Networks[0].Announced, ",") != "AS64500" {
		t.Fatalf("networks = %+v", r.Networks)
	}
	if len(r.Foreign) != 1 || r.Foreign[0].Domain != "partner-co.com" || r.Foreign[0].Names != 2 ||
		strings.Join(r.Foreign[0].Addresses, ",") != "203.0.113.55" {
		t.Errorf("foreign names = %+v", r.Foreign)
	}
	if strings.Join(r.Unused, ",") != "2620:0:2810::/48" || r.Networks[1].Version != 6 {
		t.Errorf("unused = %v, networks = %+v", r.Unused, r.Networks)
	}
	if len(r.ASNs) != 1 || r.ASNs[0].Number != "AS64500" || r.ASNs[0].Name != "OWASP-FOUNDATION" ||
		len(r.ASNs[0].Foreign) != 0 {
		t.Errorf("autonomous systems = %+v", r.ASNs)
	}
	if r.Resolved != 5 || r.Aliased != 2 || r.Unresolved != 1 || len(r.Hosting) != 4 {
		t.Fatalf("resolved %d, unresolved %d, hosting %+v", r.Resolved, r.Unresolved, r.Hosting)
	}
	// the names with an address are those the subdomains lens says resolve
	if sub, err := FindSubdomains(context.Background(), g, graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		r.Root, LensLimits{}); err != nil || sub.Resolving != r.Resolved-r.AliasOnly {
		t.Errorf("subdomains counts %d resolving names, network %d less %d (%v)", sub.Resolving, r.Resolved,
			r.AliasOnly, err)
	}
	// mail.owasp.org resolves to an address with no stored netblock; its
	// range puts it in the university's own space.
	byParty := map[string]HostingShare{}
	for _, h := range r.Hosting {
		byParty[h.Party] = h
	}
	own, cdn := byParty["OWASP Foundation"], byParty["FASTLY"]
	if !own.Own || own.Names != 2 || !strings.Contains(strings.Join(own.Examples, ","), "mail.owasp.org") {
		t.Errorf("own hosting = %+v", own)
	}
	if cdn.Own || cdn.Party != "FASTLY" || cdn.Names != 1 || strings.Join(cdn.Networks, ",") != "151.101.0.0/16" {
		t.Errorf("provider hosting = %+v", cdn)
	}
	// An alias is hosted where its target's addresses are, counted once
	// however many addresses there are.
	if aws := byParty["AMAZON-02"]; aws.Names != 1 || strings.Join(aws.Examples, ",") != "cdn.owasp.org" ||
		strings.Join(aws.Networks, ",") != "13.32.0.0/15" {
		t.Errorf("alias hosting = %+v", r.Hosting)
	}
	// An alias to a name with no stored address is hosted by the target's
	// domain.
	if shop := byParty["myshopify.com"]; shop.Names != 1 {
		t.Errorf("alias without an address = %+v", r.Hosting)
	}

	// A drawing's holding organization is a stored one: the subject's own
	// for its own space, and none for a party named by a registration record
	// (FASTLY, AMAZON-02) or a domain (myshopify.com).
	for _, p := range r.Paths {
		switch {
		case p.Own && len(r.Owners) == 1:
			if p.Holder != r.Owners[0] || p.HolderID == "" {
				t.Errorf("own space held by %q (%s), want %q", p.Holder, p.HolderID, r.Owners[0])
			}
		case p.Own:
			if p.HolderID != "" {
				t.Errorf("own space with %d owners held by %q", len(r.Owners), p.Holder)
			}
		case p.HolderID != "":
			t.Errorf("%s is held by %q, a party no stored organization stands for", p.Name, p.Holder)
		}
	}

	text := FormatNetworkReport(r)
	for _, want := range []string{"1 IPv4 and 1 IPv6 netblock(s)", "announced by AS64500",
		"OWASP Foundation (its networks): 2 (40%)", "FASTLY: 1 (20%)",
		"(2 through an alias, 1 of them to a name with no stored address)", "none of its names use (1): 2620:0:2810::/48",
		"Names with no stored address: 1", "partner-co.com: 2 name(s) on 203.0.113.55"} {
		if !strings.Contains(text, want) {
			t.Errorf("report lacks %q:\n%s", want, text)
		}
	}
}

// TestNetworkHostingNamesCloudProvider checks that an address published in a
// provider's range feed, stored as a Netblock -> provider -> Organization,
// is attributed to that provider in the hosting breakdown, whether or not a
// registrant is stored on the block too.
func TestNetworkHostingNamesCloudProvider(t *testing.T) {
	for _, withRegistrant := range []bool{false, true} {
		testNetworkHostingNamesCloudProvider(t, withRegistrant)
	}
}

func testNetworkHostingNamesCloudProvider(t *testing.T, withRegistrant bool) {
	t.Helper()

	g := graphtest.VendorFixture()
	add := func(id, typ, key string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: key, Content: content}
	}
	link := func(from, label, to string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: "SimpleRelation"})
	}

	add("host.owasp.org", "FQDN", "host.owasp.org", map[string]any{"name": "host.owasp.org"})
	add("ip-cloud", "IPAddress", "52.95.4.5", map[string]any{"address": "52.95.4.5"})
	add("nb-cloud", "Netblock", "52.95.0.0/16", map[string]any{"cidr": "52.95.0.0/16"})
	add("org-aws", "Organization", "org-aws", map[string]any{"name": "Amazon Web Services"})
	link("owasp.org", "node", "host.owasp.org")
	g.Links = append(g.Links, graph.Relation{ID: "host-a", FromID: "host.owasp.org", ToID: "ip-cloud",
		Label: "dns_record", Type: "BasicDNSRelation", Content: map[string]any{"header": map[string]any{"rr_type": 1}}})
	link("nb-cloud", "contains", "ip-cloud")
	// The provider the range feed published names the block's hosting. The
	// feed's region and service are stored as properties on the block.
	link("nb-cloud", "provider", "org-aws")
	if withRegistrant {
		// The block's registrant is one of the provider's legal entities;
		// the provider's own feed still names the hosting.
		add("ipnet-cloud", "IPNetRecord", "52.95.0.0/16", map[string]any{"name": "AMAZON-4"})
		add("cr-amazon", "ContactRecord", "cr-amazon", map[string]any{"discovered_at": "rdap"})
		add("org-amazon", "Organization", "org-amazon", map[string]any{"name": "amazon.com"})
		link("nb-cloud", "registration", "ipnet-cloud")
		link("ipnet-cloud", "registrant_contact", "cr-amazon")
		link("cr-amazon", "organization", "org-amazon")
	}
	g.EvidenceByID = map[string][]graph.Evidence{
		"nb-cloud": {graphtest.SimpleProp("cloud_region", "us-east-1"), graphtest.SimpleProp("cloud_service", "S3")},
	}

	r, err := FindNetworkInfrastructure(context.Background(), g,
		graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}, g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}

	var aws *HostingShare
	for i := range r.Hosting {
		if strings.EqualFold(r.Hosting[i].Party, "Amazon Web Services") {
			aws = &r.Hosting[i]
		}
	}
	if aws == nil {
		t.Fatalf("the cloud provider is not a hosting party: %+v", r.Hosting)
	}
	if aws.Own || aws.Names != 1 || strings.Join(aws.Examples, ",") != "host.owasp.org" {
		t.Errorf("cloud provider hosting = %+v", aws)
	}
	if strings.Join(aws.Regions, ",") != "us-east-1" || strings.Join(aws.Services, ",") != "S3" {
		t.Errorf("cloud region/service = %+v", aws)
	}

	// the provider is the stored organization holding the block
	held := false
	for _, p := range r.Paths {
		if p.Name == "host.owasp.org" && p.Address != "" {
			held = p.HolderID == "org-aws"
		}
	}
	if !held {
		t.Errorf("host.owasp.org is not held by the provider: %+v", r.Paths)
	}

	if text := FormatNetworkReport(r); !strings.Contains(text, "[us-east-1]") || !strings.Contains(text, "(S3)") {
		t.Errorf("report lacks cloud region/service:\n%s", text)
	}
}

func TestFindNetworkInfrastructureLimits(t *testing.T) {
	g := networkFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	if _, err := FindNetworkInfrastructure(context.Background(), g, nil, g.Assets["owasp.org"],
		LensLimits{}); err == nil {
		t.Error("the lens ran without relationship semantics")
	}
	if _, err := FindNetworkInfrastructure(context.Background(), g, catalog, g.Assets["owasp.org"],
		LensLimits{MaxReads: -1}); err == nil {
		t.Error("a negative read limit was accepted")
	}

	r, err := FindNetworkInfrastructure(context.Background(), g, catalog, g.Assets["owasp.org"],
		LensLimits{MaxReads: 5})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Truncated || !strings.Contains(FormatNetworkReport(r), "Results are partial") {
		t.Errorf("a five-read scan was not reported as partial: %+v", r)
	}
}

// rangedGraph adds range searches to the fixture: the addresses and
// netblocks it stores, by their ranges, as asset-db's IPRangeReader finds
// them.
type rangedGraph struct{ graphtest.VendorGraph }

func (r rangedGraph) AddressesInRange(_ context.Context, prefix netip.Prefix, limit int) ([]graph.Asset, bool, error) {
	var out []graph.Asset
	for _, a := range r.Assets {
		if addr, err := netip.ParseAddr(graph.ContentString(a, "address")); err == nil && a.Type == "IPAddress" &&
			prefix.Contains(addr) {
			out = append(out, a)
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	if len(out) > limit {
		return out[:limit], true, nil
	}

	return out, false, nil
}

func (r rangedGraph) NetblocksContaining(_ context.Context, addr netip.Addr, limit int) ([]graph.Asset, error) {
	var out []graph.Asset
	for _, a := range r.Assets {
		if p, err := netip.ParsePrefix(graph.ContentString(a, "cidr")); err == nil && a.Type == "Netblock" &&
			p.Contains(addr) {
			out = append(out, a)
		}
	}

	sort.Slice(out, func(i, j int) bool {
		return netip.MustParsePrefix(out[i].Key).Bits() > netip.MustParsePrefix(out[j].Key).Bits()
	})
	return out[:min(limit, len(out))], nil
}

// With range searches, the lens counts addresses stored inside the
// subject's netblocks that no edge links to the netblock, and names the
// network of an address stored with no netblock.
func TestNetworkLensReadsRanges(t *testing.T) {
	g := networkFixture()
	// an address inside the university's space with no contains edge, and
	// a name of another domain on it
	g.Assets["ip-unlinked"] = graph.Asset{ID: "ip-unlinked", Type: "IPAddress", Key: "203.0.113.77",
		Content: map[string]any{"address": "203.0.113.77"}}
	g.Assets["vpn.partner-co.com"] = graph.Asset{ID: "vpn.partner-co.com", Type: "FQDN", Key: "vpn.partner-co.com",
		Content: map[string]any{"name": "vpn.partner-co.com"}}
	g.Links = append(g.Links, graph.Relation{ID: "unlinked-a", FromID: "vpn.partner-co.com", ToID: "ip-unlinked",
		Label: "dns_record", Type: "BasicDNSRelation", Content: map[string]any{"header": map[string]any{"rr_type": 1}}})
	// a provider address with no contains edge to its stored netblock
	g.Assets["ip-aws3"] = graph.Asset{ID: "ip-aws3", Type: "IPAddress", Key: "13.32.9.9",
		Content: map[string]any{"address": "13.32.9.9"}}
	g.Assets["api.owasp.org"] = graph.Asset{ID: "api.owasp.org", Type: "FQDN", Key: "api.owasp.org",
		Content: map[string]any{"name": "api.owasp.org"}}
	g.Links = append(g.Links,
		graph.Relation{ID: "owasp-node-api", FromID: "owasp.org", ToID: "api.owasp.org", Label: "node",
			Type: "SimpleRelation"},
		graph.Relation{ID: "api-a", FromID: "api.owasp.org", ToID: "ip-aws3", Label: "dns_record",
			Type: "BasicDNSRelation", Content: map[string]any{"header": map[string]any{"rr_type": 1}}})

	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	without, err := FindNetworkInfrastructure(context.Background(), g, catalog, g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}

	with, err := FindNetworkInfrastructure(context.Background(), rangedGraph{g}, catalog, g.Assets["owasp.org"],
		LensLimits{})
	if err != nil {
		t.Fatal(err)
	}

	// every address stored in the range is counted: 203.0.113.11, 5.5, 7.7
	// and 9.9, two of them linked to nothing that leads the lens to them
	if without.Networks[0].Addresses != 2 || with.Networks[0].Addresses != 4 {
		t.Errorf("addresses in 203.0.113.0/24: %d without range reads, %d with; want 2 and 4",
			without.Networks[0].Addresses, with.Networks[0].Addresses)
	}
	if len(with.Foreign) != 1 || with.Foreign[0].Names != 3 ||
		strings.Join(with.Foreign[0].Addresses, ",") != "203.0.113.55,203.0.113.77" {
		t.Errorf("foreign names with range reads = %+v", with.Foreign)
	}

	party := func(r NetworkReport) HostingShare {
		for _, h := range r.Hosting {
			if strings.Contains(strings.Join(h.Examples, ","), "api.owasp.org") {
				return h
			}
		}

		return HostingShare{}
	}
	if p := party(without); p.Party != UnattributedAddresses {
		t.Errorf("without range reads, api.owasp.org is hosted by %q", p.Party)
	}
	if p := party(with); p.Party != "AMAZON-02" || strings.Join(p.Networks, ",") != "13.32.0.0/15" {
		t.Errorf("with range reads, api.owasp.org is hosted by %+v", p)
	}
}

// The third-party lens names the network holding an address that is stored
// with no netblock, when the graph can search by range.
func TestThirdPartiesNameAddressNetworksByRange(t *testing.T) {
	g := networkFixture()
	g.Assets["ip-aws3"] = graph.Asset{ID: "ip-aws3", Type: "IPAddress", Key: "13.32.9.9",
		Content: map[string]any{"address": "13.32.9.9"}}
	g.Assets["api.owasp.org"] = graph.Asset{ID: "api.owasp.org", Type: "FQDN", Key: "api.owasp.org",
		Content: map[string]any{"name": "api.owasp.org"}}
	g.Links = append(g.Links,
		graph.Relation{ID: "owasp-node-api", FromID: "owasp.org", ToID: "api.owasp.org", Label: "node",
			Type: "SimpleRelation"},
		graph.Relation{ID: "api-a", FromID: "api.owasp.org", ToID: "ip-aws3", Label: "dns_record",
			Type: "BasicDNSRelation", Content: map[string]any{"header": map[string]any{"rr_type": 1}}})

	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	hostOf := func(gr graph.Graph) []string {
		r, err := SearchThirdPartiesWithin(context.Background(), gr, catalog, g.Assets["owasp.org"], LensLimits{})
		if err != nil {
			t.Fatal(err)
		}

		var out []string
		for _, v := range r.Vendors {
			if strings.Contains(strings.Join(v.Examples, ","), "api.owasp.org") {
				out = append(out, v.Vendor)
			}
		}

		sort.Strings(out)
		return out
	}

	if got := hostOf(g); slices.Contains(got, "AMAZON-02") {
		t.Errorf("without range reads the address's network was named: %v", got)
	}
	if got := hostOf(rangedGraph{g}); !slices.Contains(got, "AMAZON-02") {
		t.Errorf("with range reads, api.owasp.org's vendors are %v, want AMAZON-02 among them", got)
	}
}

// Names resolving to private addresses are hosted on private or reserved
// addresses, not by a party named after the private range.
func TestNetworkHostingPrivateAddresses(t *testing.T) {
	g := networkFixture()
	g.Assets["intranet.owasp.org"] = graph.Asset{ID: "intranet.owasp.org", Type: "FQDN", Key: "intranet.owasp.org",
		Content: map[string]any{"name": "intranet.owasp.org"}}
	g.Assets["ip-private"] = graph.Asset{ID: "ip-private", Type: "IPAddress", Key: "10.1.2.3",
		Content: map[string]any{"address": "10.1.2.3"}}
	g.Assets["nb-private"] = graph.Asset{ID: "nb-private", Type: "Netblock", Key: "10.0.0.0/8",
		Content: map[string]any{"cidr": "10.0.0.0/8"}}
	g.Links = append(g.Links,
		graph.Relation{ID: "intranet-node", FromID: "owasp.org", ToID: "intranet.owasp.org", Label: "node",
			Type: "SimpleRelation"},
		graph.Relation{ID: "intranet-a", FromID: "intranet.owasp.org", ToID: "ip-private", Label: "dns_record",
			Type: "BasicDNSRelation"},
		graph.Relation{ID: "private-contains", FromID: "nb-private", ToID: "ip-private", Label: "contains",
			Type: "SimpleRelation"})

	r, err := FindNetworkInfrastructure(context.Background(), g,
		graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}, g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range r.Hosting {
		if h.Party == "10.0.0.0/8" {
			t.Errorf("the private range is listed as a hosting party: %+v", h)
		}
		if h.Party == PrivateAddresses && slices.Contains(h.Examples, "intranet.owasp.org") {
			return
		}
	}
	t.Errorf("hosting = %+v, want intranet.owasp.org on %s", r.Hosting, PrivateAddresses)
}

// The subject's own space is held by the subject when it is an
// organization, else by its one owner; with several owners, or none, by no
// organization.
func TestOwnOrganization(t *testing.T) {
	org := graph.Asset{ID: "o1", Type: "Organization"}
	other := graph.Asset{ID: "o2", Type: "Organization"}
	domain := graph.Asset{ID: "d1", Type: "FQDN"}
	for _, c := range []struct {
		root   graph.Asset
		owners []graph.Asset
		want   string
	}{
		{org, []graph.Asset{other}, "o1"},
		{domain, []graph.Asset{org}, "o1"},
		{domain, []graph.Asset{org, other}, ""},
		{domain, nil, ""},
	} {
		if got := ownOrganization(c.root, c.owners).ID; got != c.want {
			t.Errorf("ownOrganization(%s, %d owners) = %q, want %q", c.root.ID, len(c.owners), got, c.want)
		}
	}
}

// A probe stores a service on the name it reached it by: an own netblock
// counts the services of the names resolving into it as well as those on
// its addresses, each once.
func TestOwnNetworkCountsNamesServices(t *testing.T) {
	g := networkFixture()
	g.Assets["svc-mail"] = graph.Asset{ID: "svc-mail", Type: "Service", Key: "mail.owasp.org:tcp:443",
		Content: map[string]any{"unique_id": "mail.owasp.org:tcp:443"}}
	for _, id := range []string{"mail-port-443", "mail-port-443-again"} {
		g.Links = append(g.Links, graph.Relation{ID: id, FromID: "mail.owasp.org", ToID: "svc-mail",
			Label: "port", Type: "PortRelation"})
	}

	r, err := FindNetworkInfrastructure(context.Background(), g,
		graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Networks) == 0 || r.Networks[0].CIDR != "203.0.113.0/24" || r.Networks[0].Services != 1 {
		t.Errorf("networks = %+v", r.Networks)
	}
}

// An address the name's SPF record authorizes to send its mail is not where
// the name resolves: it is not counted as the name's hosting.
func TestSPFAuthorizedAddressIsNotHosting(t *testing.T) {
	g := networkFixture()
	g.Assets["ip-spf"] = graph.Asset{ID: "ip-spf", Type: "IPAddress", Key: "198.51.100.7",
		Content: map[string]any{"address": "198.51.100.7"}}
	g.Links = append(g.Links, graph.Relation{ID: "owasp-spf", FromID: "owasp.org", ToID: "ip-spf",
		Label: "spf_authorizes", Type: "SimpleRelation"})

	r, err := FindNetworkInfrastructure(context.Background(), g,
		graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range r.Hosting {
		if h.Party == UnattributedAddresses {
			t.Errorf("an SPF-authorized address hosts %v", h.Examples)
		}
	}
	for _, p := range r.Paths {
		if p.Address == "198.51.100.7" {
			t.Errorf("a hosting path through the SPF-authorized address: %+v", p)
		}
	}

	// the answer names the records it rests on, so it can be cited: the
	// address record, not the SPF authorization
	var ids []string
	for _, w := range r.Witnesses() {
		ids = append(ids, w.EdgeID)
	}
	if !slices.Contains(ids, "mail-a") || slices.Contains(ids, "owasp-spf") {
		t.Errorf("witness edges = %v", ids)
	}
}
