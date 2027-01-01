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

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/graphtest"
)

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

// A netblock that stores more addresses than one range read returns is
// counted whole, and the report is not partial for it.
func TestNetworkLensCountsALargeNetblockWhole(t *testing.T) {
	g := networkFixture()
	const block = "203.0.113.0/24"
	stored := map[string]bool{}
	for _, a := range g.Assets {
		if a.Type == "IPAddress" {
			stored[graph.ContentString(a, "address")] = true
		}
	}
	for i := range 256 {
		ip := netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}).String()
		if !stored[ip] {
			g.Assets["ip-"+ip] = graph.Asset{ID: "ip-" + ip, Type: "IPAddress", Key: ip, Content: map[string]any{"address": ip}}
		}
	}

	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	r, err := FindNetworkInfrastructure(context.Background(), pagedRanges{rangedGraph{g}}, catalog, g.Assets["owasp.org"],
		LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Truncated {
		t.Errorf("the report is partial: %s", r.Reason)
	}
	at := slices.IndexFunc(r.Networks, func(n OwnNetwork) bool { return n.CIDR == block })
	if at < 0 || r.Networks[at].Addresses != 256 {
		t.Errorf("networks = %+v, want all 256 addresses of %s", r.Networks, block)
	}
}

// pagedRanges returns few addresses in one range read.
type pagedRanges struct{ rangedGraph }

func (p pagedRanges) AddressesInRange(ctx context.Context, prefix netip.Prefix, _ int) ([]graph.Asset, bool, error) {
	return p.rangedGraph.AddressesInRange(ctx, prefix, 10)
}
