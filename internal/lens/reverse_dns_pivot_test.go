// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"fmt"
	"slices"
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
	link("ipr", "cr1", "registrant")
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
	// record is for another address: the supporting signal
	if s := got["acme-partner.org"]; !slices.Equal(s, []string{SigReverseDNSOwnNetwork}) {
		t.Errorf("acme-partner.org: signals %v, want only %s", s, SigReverseDNSOwnNetwork)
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
