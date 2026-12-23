// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// reverseGraph registers 192.0.2.0/24 to the organization and stores four of
// its addresses with their reverse DNS: .10 names www.acme-legacy.org, whose
// address record points back at .10; .11 names mail.acme-legacy.org, which
// has no address record; .20 names host.acme-partner.org, whose address
// record points at .10, another address; .30 names www.acme.com, one of the
// organization's own domains; .40 and .41 name hosts of an internal
// network, which no registry holds. tenants more addresses each name a host
// of a domain of its own.
func reverseGraph(tenants int) graphtest.FakeGraph {
	g := relatedDomainsGraph()
	add := func(id, typ, key string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: key, Content: content}
	}
	link := func(from, to, label string) {
		g.Links = append(g.Links, graph.Relation{ID: label + from + to, FromID: from, ToID: to, Label: label,
			Type: "SimpleRelation"})
	}
	record := func(from, to string, rrType int) {
		g.Links = append(g.Links, graph.Relation{ID: "dnsrec" + from + to, FromID: from, ToID: to,
			Label: "dns_record", Type: "BasicDNSRelation",
			Content: map[string]any{"header": map[string]any{"rr_type": rrType}}})
	}
	// named stores the address 192.0.2.n with a PTR record naming host, and
	// returns the IDs of the address and of the host
	named := func(n int, host string) (string, string) {
		addr, rev, name := fmt.Sprintf("ip%d", n), fmt.Sprintf("rev%d", n), fmt.Sprintf("host%d", n)
		add(addr, "IPAddress", fmt.Sprintf("192.0.2.%d", n), map[string]any{"address": fmt.Sprintf("192.0.2.%d", n)})
		link("nb", addr, "contains")
		add(rev, "FQDN", fmt.Sprintf("%d.2.0.192.in-addr.arpa", n),
			map[string]any{"name": fmt.Sprintf("%d.2.0.192.in-addr.arpa", n)})
		link(addr, rev, "ptr_record")
		add(name, "FQDN", host, map[string]any{"name": host})
		record(rev, name, rrTypePTR)
		return addr, name
	}

	add("ipr", "IPNetRecord", "ipr", map[string]any{"cidr": "192.0.2.0/24"})
	link("ipr", "cr1", "registrant_contact")
	add("nb", "Netblock", "192.0.2.0/24", map[string]any{"cidr": "192.0.2.0/24"})
	link("nb", "ipr", "registration")

	addr10, legacy := named(10, "www.acme-legacy.org")
	record(legacy, addr10, 1)
	named(11, "mail.acme-legacy.org")
	_, partner := named(20, "host.acme-partner.org")
	record(partner, addr10, 1)
	named(30, "www.acme.com")
	named(40, "printer.acme.local")
	named(41, "studio.acme-internal")
	for i := 0; i < tenants; i++ {
		named(100+i, fmt.Sprintf("www.tenant%d-example.org", i))
	}
	return g
}

func TestReverseDNSPivot(t *testing.T) {
	g := reverseGraph(0)
	got := identitySignals(t, g)

	// both sides agree about www.acme-legacy.org: the strong signal, alone
	if s := got["acme-legacy.org"]; !slices.Equal(s, []string{SigHostInOwnNetwork}) {
		t.Errorf("acme-legacy.org: signals %v, want only %s", s, SigHostInOwnNetwork)
	}
	// the organization alone names host.acme-partner.org, whose address
	// record is for another address of the network: the two supporting
	// signals
	if s := got["acme-partner.org"]; !slices.Equal(s, []string{SigReverseDNSOwnNetwork, SigResolvesIntoOwnNetwork}) {
		t.Errorf("acme-partner.org: signals %v, want %s and %s", s, SigReverseDNSOwnNetwork,
			SigResolvesIntoOwnNetwork)
	}
	for _, id := range []string{SigHostInOwnNetwork, SigReverseDNSOwnNetwork} {
		if slices.Contains(got["acme.com"], id) {
			t.Errorf("the organization's own domain was a candidate through %s", id)
		}
	}
	// names of an internal network are not registered domains
	for _, name := range []string{"acme.local", "printer.acme.local", "studio.acme-internal"} {
		if s, ok := got[name]; ok {
			t.Errorf("%s, which no registry holds, was a candidate: %v", name, s)
		}
	}

	r, err := FindRelatedDomains(context.Background(), g, nil, "acme")
	if err != nil {
		t.Fatal(err)
	}
	expand, review := HorizontalExpansion(r)
	in := func(list []HorizontalDomain, domain string) bool {
		return slices.ContainsFunc(list, func(d HorizontalDomain) bool { return d.Domain == domain })
	}
	if !in(expand, "acme-legacy.org") || in(expand, "acme-partner.org") || !in(review, "acme-partner.org") {
		t.Errorf("expand = %v, review = %v; want the confirmed domain to expand and the other to wait", expand, review)
	}
}

// Names of an internal network do not count toward the hub limit: with
// two registered domains and the two internal names, a netblock at the
// limit less two is still the organization's.
func TestReverseDNSPivotCountsOnlyRegisteredDomains(t *testing.T) {
	limit := relatedHub(SigReverseDNSOwnNetwork).Limit
	if limit < 3 {
		t.Skip("the hub limit leaves no room for the fixture's own domains")
	}
	got := identitySignals(t, reverseGraph(limit-2))
	if s := got["acme-legacy.org"]; !slices.Equal(s, []string{SigHostInOwnNetwork}) {
		t.Errorf("acme-legacy.org: signals %v, want only %s: the internal names counted as domains", s,
			SigHostInOwnNetwork)
	}
}

// A netblock whose reverse DNS names more registered domains than the hub
// limit is a provider's: it gives no signal, and the report says so.
func TestReverseDNSPivotSkipsAProvidersNetblock(t *testing.T) {
	limit := relatedHub(SigReverseDNSOwnNetwork).Limit
	g := reverseGraph(limit)
	got := identitySignals(t, g)
	for domain, signals := range got {
		if slices.Contains(signals, SigHostInOwnNetwork) || slices.Contains(signals, SigReverseDNSOwnNetwork) {
			t.Errorf("%s: signals %v from a netblock that names %d more domains", domain, signals, limit)
		}
	}

	r, err := FindRelatedDomains(context.Background(), g, nil, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(r.HubSkips, func(s HubSkip) bool { return s.Kind == "netblock reverse DNS" }) {
		t.Errorf("the skipped netblock is not reported: %+v", r.HubSkips)
	}
}

func TestSOAPrimaryPivot(t *testing.T) {
	has := func(g graphtest.FakeGraph, domain string) bool {
		return slices.Contains(identitySignals(t, g)[domain], SigSOAPrimaryServer)
	}

	// the organization's zone is edited on a server of another domain
	if !has(soaGraph("root@acme.net", "ns0.acme-legacy.org"), "acme-legacy.org") {
		t.Error("the domain of the zone's primary server is not a candidate")
	}
	// a primary inside the organization's own domains names no other domain
	if has(soaGraph("root@acme.net", "ns1.acme.net"), "acme.net") {
		t.Error("the organization's own domain was a candidate")
	}
	// a managed-DNS provider's primary, and a DNS host's default mailbox
	if has(soaGraph("root@acme.net", "quip.ns.cloudflare.com"), "cloudflare.com") {
		t.Error("a managed-DNS provider's domain was a candidate")
	}
	if has(soaGraph("hostmaster@registrar-servers.example", "dns1.registrar-servers.example"),
		"registrar-servers.example") {
		t.Error("a DNS host with its default mailbox was a candidate")
	}

	// a server more registered domains name as primary than the hub limit
	g := soaGraph("root@acme.net", "ns0.acme-legacy.org")
	for i := 0; i <= relatedHub(SigSOAPrimaryServer).Limit; i++ {
		id := fmt.Sprintf("zone%d", i)
		g.Assets[id] = graph.Asset{ID: id, Type: "FQDN", Key: fmt.Sprintf("customer%d.example", i),
			Content: map[string]any{"name": fmt.Sprintf("customer%d.example", i)}}
		g.Links = append(g.Links, graph.Relation{ID: "soa" + id, FromID: id, ToID: "mname", Label: "dns_record",
			Type: "SimpleRelation", Content: map[string]any{"header": map[string]any{"rr_type": rrTypeSOA}}})
	}
	if has(g, "acme-legacy.org") {
		t.Error("a primary server shared by more domains than the hub limit still counted")
	}
}

// resolvingGraph is reverseGraph with one more address of the netblock for
// each domain, from 192.0.2.50 on, that no PTR record names and that the
// domain's www host has an address record to.
func resolvingGraph(domains ...string) graphtest.FakeGraph {
	g := reverseGraph(0)
	for i, d := range domains {
		addr, host := fmt.Sprintf("fwdip%d", i), fmt.Sprintf("fwdhost%d", i)
		ip, name := fmt.Sprintf("192.0.2.%d", 50+i), "www."+d
		g.Assets[addr] = graph.Asset{ID: addr, Type: "IPAddress", Key: ip, Content: map[string]any{"address": ip}}
		g.Assets[host] = graph.Asset{ID: host, Type: "FQDN", Key: name, Content: map[string]any{"name": name}}
		g.Links = append(g.Links,
			graph.Relation{ID: "contains" + addr, FromID: "nb", ToID: addr, Label: "contains", Type: "SimpleRelation"},
			graph.Relation{ID: "dnsrec" + host + addr, FromID: host, ToID: addr, Label: "dns_record",
				Type: "BasicDNSRelation", Content: map[string]any{"header": map[string]any{"rr_type": 1}}})
	}
	return g
}

// A domain another signal found is corroborated when a host of it resolves
// into the organization's netblock. The signal proposes no domain of its
// own, is not added to a domain confirmed both ways, and never expands
// scope, with the reverse DNS of the same network either.
func TestResolvingIntoTheNetworkOnlyCorroborates(t *testing.T) {
	// acme.io is a candidate through the organization's certificate;
	// nothing else names acme-stranger.org
	g := resolvingGraph("acme.io", "acme-stranger.org")
	got := identitySignals(t, g)
	if !slices.Contains(got["acme.io"], SigResolvesIntoOwnNetwork) {
		t.Errorf("acme.io: signals %v, want %s among them", got["acme.io"], SigResolvesIntoOwnNetwork)
	}
	if s, ok := got["acme-stranger.org"]; ok {
		t.Errorf("a domain only its own address record ties to the organization was proposed: %v", s)
	}
	if slices.Contains(got["acme-legacy.org"], SigResolvesIntoOwnNetwork) {
		t.Errorf("acme-legacy.org: signals %v count its address record twice", got["acme-legacy.org"])
	}

	r, err := FindRelatedDomains(context.Background(), g, nil, "acme")
	if err != nil {
		t.Fatal(err)
	}
	expand, review := HorizontalExpansion(r)
	partner := func(d HorizontalDomain) bool { return d.Domain == "acme-partner.org" }
	if slices.ContainsFunc(expand, partner) {
		t.Error("two supporting signals expanded the scope")
	}
	i := slices.IndexFunc(review, partner)
	if i < 0 {
		t.Fatalf("acme-partner.org is not left for review: %v", review)
	}
	if alone := HorizontalConfidence(SigReverseDNSOwnNetwork); review[i].Confidence <= alone {
		t.Errorf("confidence %d with the address record, %d with the reverse DNS alone", review[i].Confidence, alone)
	}

	if s, ok := LookupHorizontalSignal(SigResolvesIntoOwnNetwork); !ok || s.Strength != StrengthSupporting ||
		s.AssertedBy != AssertedByCandidate {
		t.Errorf("the catalog entry: %+v", s)
	}
}

// A netblock that more registered domains resolve into than the hub limit
// hosts other parties' sites: it corroborates none, and the report says so.
func TestResolvingIntoAProvidersNetblockIsSkipped(t *testing.T) {
	domains := []string{"acme.io"}
	for i := 0; i < relatedHub(SigResolvesIntoOwnNetwork).Limit; i++ {
		domains = append(domains, fmt.Sprintf("tenant%d-example.org", i))
	}
	g := resolvingGraph(domains...)
	for domain, signals := range identitySignals(t, g) {
		if slices.Contains(signals, SigResolvesIntoOwnNetwork) {
			t.Errorf("%s: signals %v from a netblock that hosts %d more domains", domain, signals, len(domains))
		}
	}

	r, err := FindRelatedDomains(context.Background(), g, nil, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(r.HubSkips, func(s HubSkip) bool { return s.Kind == "netblock address records" }) {
		t.Errorf("the skipped netblock is not reported: %+v", r.HubSkips)
	}
}

// rangedFake adds a range search to the fixture, as asset-db's
// IPRangeReader makes it: the stored addresses inside a prefix in address
// order, at most perRead of them in one read.
type rangedFake struct {
	graphtest.FakeGraph
	perRead int
}

func (r rangedFake) AddressesInRange(_ context.Context, prefix netip.Prefix, limit int) ([]graph.Asset, bool, error) {
	var out []graph.Asset
	for _, a := range r.Assets {
		if addr, err := netip.ParseAddr(graph.ContentString(a, "address")); err == nil && a.Type == "IPAddress" &&
			prefix.Contains(addr) {
			out = append(out, a)
		}
	}

	sort.Slice(out, func(i, j int) bool {
		return netip.MustParseAddr(out[i].Key).Less(netip.MustParseAddr(out[j].Key))
	})
	if n := min(limit, r.perRead); len(out) > n {
		return out[:n], true, nil
	}
	return out, false, nil
}

func (r rangedFake) NetblocksContaining(context.Context, netip.Addr, int) ([]graph.Asset, error) {
	return nil, graph.ErrUnsupported
}

// An address a candidate resolves to is in the organization's netblock by
// its range, whether or not the netblock is linked to it: the engine links
// the two only when it works on the address.
func TestAddressesInTheNetblocksRangeNeedNoEdge(t *testing.T) {
	g := resolvingGraph("acme.io")
	g.Links = slices.DeleteFunc(g.Links, func(r graph.Relation) bool { return r.ID == "containsfwdip0" })

	// without a range search, only the netblock's edges say what it holds
	if s := identitySignals(t, g)["acme.io"]; slices.Contains(s, SigResolvesIntoOwnNetwork) {
		t.Fatalf("acme.io: signals %v from an address the netblock is not linked to", s)
	}

	r, err := FindRelatedDomains(context.Background(), rangedFake{g, 1000}, nil, "acme")
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(r.Domains, func(d HorizontalDomain) bool { return d.Domain == "acme.io" })
	if i < 0 || !slices.Contains(r.Domains[i].SignalIDs, SigResolvesIntoOwnNetwork) {
		t.Errorf("acme.io was not corroborated by an address in the netblock's range: %+v", r.Domains)
	}
	// the reverse DNS signals are found as before
	j := slices.IndexFunc(r.Domains, func(d HorizontalDomain) bool { return d.Domain == "acme-legacy.org" })
	if j < 0 || !slices.Equal(r.Domains[j].SignalIDs, []string{SigHostInOwnNetwork}) {
		t.Errorf("acme-legacy.org with a range search: %+v", r.Domains)
	}
}

// A range holding more addresses than one read returns is read by halves.
func TestRangeAddressesReadsALargeRangeByHalves(t *testing.T) {
	g := resolvingGraph("acme.io")
	var want []string
	for id, a := range g.Assets {
		if a.Type == "IPAddress" {
			want = append(want, id)
		}
	}
	sort.Strings(want)

	prefix := netip.MustParsePrefix("192.0.2.0/24")
	for _, perRead := range []int{1000, 2} {
		got := rangeAddresses(context.Background(), rangedFake{g, perRead}, prefix)
		sort.Strings(got)
		if !slices.Equal(got, want) {
			t.Errorf("%d addresses a read: got %v, want %v", perRead, got, want)
		}
	}
	if got := rangeAddresses(context.Background(), g, prefix); got != nil {
		t.Errorf("a graph with no range search returned %v", got)
	}

	for _, tc := range [][3]string{
		{"192.0.2.0/24", "192.0.2.0/25", "192.0.2.128/25"},
		{"192.0.2.6/31", "192.0.2.6/32", "192.0.2.7/32"},
		{"2001:db8::/32", "2001:db8::/33", "2001:db8:8000::/33"},
	} {
		lo, hi, ok := prefixHalves(netip.MustParsePrefix(tc[0]))
		if !ok || lo.String() != tc[1] || hi.String() != tc[2] {
			t.Errorf("the halves of %s: %s and %s (%v), want %s and %s", tc[0], lo, hi, ok, tc[1], tc[2])
		}
	}
	if _, _, ok := prefixHalves(netip.MustParsePrefix("192.0.2.1/32")); ok {
		t.Error("a single address was split")
	}
}
