// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	amassdns "github.com/owasp-amass/amass/v5/internal/net/dns"
)

// Related domains found through the organization's own address space and
// zones. An organization that renamed itself, or runs a second name, often
// has no certificate or registration tying the two domains, but keeps hosts
// of both in one network and serves one zone from a server of the other.

// rrTypePTR is the PTR record type.
const rrTypePTR = 12

// registeredNetblock is a netblock whose registration names the
// organization as registrant, with the edge that says so.
type registeredNetblock struct {
	id  string
	reg graph.WitnessEdge
}

// registeredNetblocks returns the netblocks registered to the organization
// the contacts name (Netblock --registration--> IPNetRecord --registrant-->
// ContactRecord), each once, in the order of their IDs. Netblocks the
// organization only announces, or that a routing registry lists, are not
// its registered address space and are left out.
func registeredNetblocks(ctx context.Context, g graph.Graph, contacts []graph.Relation) []registeredNetblock {
	seen := map[string]bool{}
	var out []registeredNetblock
	for _, ce := range contacts {
		records, err := g.Edges(ctx, ce.FromID, "in", "registrant", time.Time{})
		if err != nil {
			continue
		}
		for _, re := range records {
			if rec, err := g.GetAsset(ctx, re.FromID); err != nil || rec.Type != "IPNetRecord" {
				continue
			}
			nbs, err := g.Edges(ctx, re.FromID, "in", "registration", time.Time{})
			if err != nil {
				continue
			}
			for _, ne := range nbs {
				if !seen[ne.FromID] {
					seen[ne.FromID] = true
					out = append(out, registeredNetblock{id: ne.FromID, reg: witnessOf(ne, "Netblock", "IPNetRecord")})
				}
			}
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out
}

// namedHost is a host the reverse DNS of an address in a netblock names:
// the edges from the netblock to the name, and forward, the host's own
// address record when it points back at that address.
type namedHost struct {
	name                  string
	contains, ptr, record graph.WitnessEdge
	forward               *graph.WitnessEdge
}

// stepEdges reads the edges of one kind that leave the assets ids, or, when
// forward is false, that arrive at them: one read for all of them where the
// graph can batch.
func stepEdges(ctx context.Context, g graph.Graph, ids []string, forward bool, from, label, relation,
	to string) []graph.Relation {
	if len(ids) == 0 {
		return nil
	}
	edges, err := graph.StepsFrom(ctx, g, ids, []graph.Step{{FromType: from, Label: label,
		RelationType: relation, ToType: to, Forward: forward}})
	if err != nil {
		return nil
	}
	return edges
}

// netblockAddresses reads the stored addresses of a netblock (Netblock
// --contains--> IPAddress): the edge from the netblock by address ID, and
// the IDs in the order read.
func netblockAddresses(ctx context.Context, g graph.Graph, netblockID string) (map[string]graph.Relation, []string) {
	contains := map[string]graph.Relation{}
	var addrIDs []string
	for _, e := range stepEdges(ctx, g, []string{netblockID}, true, "Netblock", "contains", "SimpleRelation",
		"IPAddress") {
		if _, ok := contains[e.ToID]; !ok {
			contains[e.ToID] = e
			addrIDs = append(addrIDs, e.ToID)
		}
	}
	return contains, addrIDs
}

// reverseNamedHosts reads the hosts the PTR records of a netblock's stored
// addresses name (IPAddress --ptr_record--> FQDN --dns_record PTR--> FQDN),
// and for each whether its own address record leads back to the same
// address (FQDN --dns_record--> IPAddress). Each step is one read for the
// whole netblock where the graph can batch, so with the read of its
// addresses (netblockAddresses) a network with thousands of them costs four
// reads.
func reverseNamedHosts(ctx context.Context, g graph.Graph, contains map[string]graph.Relation,
	addrIDs []string) []namedHost {
	step := func(ids []string, from, label, relation, to string) []graph.Relation {
		return stepEdges(ctx, g, ids, true, from, label, relation, to)
	}

	// reverse name ID -> the edge from its address
	ptrs := map[string]graph.Relation{}
	var reverseIDs []string
	for _, e := range step(addrIDs, "IPAddress", "ptr_record", "SimpleRelation", "FQDN") {
		if _, ok := ptrs[e.ToID]; !ok {
			ptrs[e.ToID] = e
			reverseIDs = append(reverseIDs, e.ToID)
		}
	}

	var records []graph.Relation
	var hostIDs []string
	seenHost := map[string]bool{}
	for _, e := range step(reverseIDs, "FQDN", "dns_record", "BasicDNSRelation", "FQDN") {
		if _, ok := ptrs[e.FromID]; !ok || relationRRType(e) != rrTypePTR {
			continue
		}
		records = append(records, e)
		if !seenHost[e.ToID] {
			seenHost[e.ToID] = true
			hostIDs = append(hostIDs, e.ToID)
		}
	}

	// host ID and address ID -> the host's address record
	forward := map[string]graph.Relation{}
	for _, e := range step(hostIDs, "FQDN", "dns_record", "BasicDNSRelation", "IPAddress") {
		forward[e.FromID+"\x00"+e.ToID] = e
	}

	read, _ := graph.AssetsByID(ctx, g, hostIDs)
	var out []namedHost
	for _, rec := range records {
		host, err := graph.AssetFrom(ctx, g, read, rec.ToID)
		if err != nil || graph.FQDNName(host) == "" {
			continue
		}

		ptr := ptrs[rec.FromID]
		h := namedHost{name: strings.ToLower(graph.FQDNName(host)),
			contains: witnessOf(contains[ptr.FromID], "Netblock", "IPAddress"),
			ptr:      witnessOf(ptr, "IPAddress", "FQDN"), record: witnessOf(rec, "FQDN", "FQDN")}
		if f, ok := forward[rec.ToID+"\x00"+ptr.FromID]; ok {
			w := witnessOf(f, "FQDN", "IPAddress")
			h.forward = &w
		}
		out = append(out, h)
	}
	return out
}

// resolvingHost is a host outside the organization's domains whose own
// address record leads to an address in a netblock registered to the
// organization: its name and registered domain, the netblock, and the edges
// from the netblock's registration to the record.
type resolvingHost struct {
	name, apex, cidr      string
	reg, contains, record graph.WitnessEdge
}

// resolvingHosts reads the hosts with an address record to one of a
// netblock's stored addresses (FQDN --dns_record--> IPAddress), in one read
// for the whole netblock where the graph can batch, and returns those of
// registered domains outside the organization's own, one for each domain,
// in the order of the domains.
func resolvingHosts(ctx context.Context, g graph.Graph, nb registeredNetblock, cidr string,
	contains map[string]graph.Relation, addrIDs, ownDomains []string) []resolvingHost {
	var records []graph.Relation
	var hostIDs []string
	seen := map[string]bool{}
	for _, e := range stepEdges(ctx, g, addrIDs, false, "FQDN", "dns_record", "BasicDNSRelation", "IPAddress") {
		if _, ok := contains[e.ToID]; !ok {
			continue
		}
		records = append(records, e)
		if !seen[e.FromID] {
			seen[e.FromID] = true
			hostIDs = append(hostIDs, e.FromID)
		}
	}

	read, _ := graph.AssetsByID(ctx, g, hostIDs)
	byApex := map[string]resolvingHost{}
	for _, rec := range records {
		host, err := graph.AssetFrom(ctx, g, read, rec.FromID)
		if err != nil {
			continue
		}
		name := strings.ToLower(graph.FQDNName(host))
		apex := graph.RegisteredDomain(name)
		if apex == "" || withinAny(name, ownDomains) || amassdns.RegistrableDomain(apex) == "" {
			continue
		}
		if h, ok := byApex[apex]; ok && h.name <= name {
			continue
		}
		byApex[apex] = resolvingHost{name: name, apex: apex, cidr: cidr, reg: nb.reg,
			contains: witnessOf(contains[rec.ToID], "Netblock", "IPAddress"),
			record:   witnessOf(rec, "FQDN", "IPAddress")}
	}

	out := make([]resolvingHost, 0, len(byApex))
	for _, h := range byApex {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].apex < out[j].apex })
	return out
}

// corroborateResolving adds the supporting signal that a candidate's own
// name, or a host under it, resolves into a netblock registered to the
// organization. The candidate's zone says so alone, and a name can be
// pointed anywhere, so the signal goes only to a domain another signal
// found (candidates), never to one it would propose itself, and not to a
// domain confirmed both ways, which counts the same record.
func corroborateResolving(hosts []resolvingHost, candidates map[string]*HorizontalDomain,
	add func(string, string, string, ...graph.WitnessEdge)) {
	for _, h := range hosts {
		d, ok := candidates[h.apex]
		if !ok || slices.Contains(d.SignalIDs, SigHostInOwnNetwork) {
			continue
		}
		add(h.apex, SigResolvesIntoOwnNetwork, fmt.Sprintf("resolves into the organization's network %s: %s",
			h.cidr, h.name), h.reg, h.contains, h.record)
	}
}

// reverseDNSPivot adds the registered domains that the reverse DNS of the
// organization's registered netblocks names. The holder of a netblock
// controls its reverse zone, so a PTR record there is the organization's
// own word for what one of its addresses is called: the supporting signal.
// When the named host's own address record points back at that address,
// whoever runs the domain's zone says the same, and the two together are
// the strong signal. A netblock whose reverse DNS names more registered
// domains than the hub limit is an access or hosting provider's, and gives
// none. It returns the hosts of other domains that resolve into the
// netblocks it kept, for corroborateResolving once every signal has named
// its candidates; a netblock more registered domains resolve into than
// that signal's hub limit gives none of those either.
func reverseDNSPivot(ctx context.Context, g graph.Graph, contacts []graph.Relation, ownDomains []string,
	skips *hubSkips, add func(string, string, string, ...graph.WitnessEdge)) []resolvingHost {
	hub := signalHub(ctx, g, relatedHub(SigReverseDNSOwnNetwork), graph.HubSource{}, "netblock reverse DNS", skips)
	resolveHub := signalHub(ctx, g, relatedHub(SigResolvesIntoOwnNetwork), graph.HubSource{},
		"netblock address records", skips)
	var resolving []resolvingHost
	for _, nb := range registeredNetblocks(ctx, g, contacts) {
		contains, addrIDs := netblockAddresses(ctx, g, nb.id)
		// registered domain -> its hosts, a confirmed one first
		byApex := map[string][]namedHost{}
		for _, h := range reverseNamedHosts(ctx, g, contains, addrIDs) {
			apex := graph.RegisteredDomain(h.name)
			if apex == "" || strings.HasSuffix(h.name, ".arpa") || withinAny(h.name, ownDomains) {
				continue
			}
			// a reverse zone is its holder's free text, and names of an
			// internal network (host.corp, a bare label) are common in it:
			// no registry holds them, so they are neither candidates nor
			// domains that count toward the hub limit
			if amassdns.RegistrableDomain(apex) == "" {
				continue
			}
			byApex[apex] = append(byApex[apex], h)
		}

		cidr := assetName(ctx, g, nb.id)
		if hub.exceeded(len(byApex), false) {
			hub.record(cidr, len(byApex), false)
			continue
		}
		into := resolvingHosts(ctx, g, nb, cidr, contains, addrIDs, ownDomains)
		if !resolveHub.over(cidr, len(into), false) {
			resolving = append(resolving, into...)
		}

		apexes := make([]string, 0, len(byApex))
		for apex := range byApex {
			apexes = append(apexes, apex)
		}
		sort.Strings(apexes)
		for _, apex := range apexes {
			hosts := byApex[apex]
			sort.Slice(hosts, func(i, j int) bool {
				if (hosts[i].forward != nil) != (hosts[j].forward != nil) {
					return hosts[i].forward != nil
				}
				return hosts[i].name < hosts[j].name
			})

			h := hosts[0]
			witness := []graph.WitnessEdge{nb.reg, h.contains, h.ptr, h.record}
			if h.forward == nil {
				add(apex, SigReverseDNSOwnNetwork, fmt.Sprintf("named in the reverse DNS of the organization's network %s: %s",
					cidr, h.name), witness...)
				continue
			}
			add(apex, SigHostInOwnNetwork, fmt.Sprintf("host inside the organization's network %s, confirmed both ways: %s",
				cidr, h.name), append(witness, *h.forward)...)
		}
	}
	return resolving
}

// soaPrimaryPivot adds the registered domain of the primary server that
// the SOA record of one of the organization's zones names, when the server
// is outside the organization's domains: the organization edits its zone on
// a server of that domain. A managed-DNS provider's server, a zone with its
// DNS host's default mailbox (providerMailbox), and a server more
// registered domains name as primary than the hub limit give none.
func soaPrimaryPivot(ctx context.Context, g graph.Graph, ownApexes, ownDomains []string, hub hubCheck,
	add func(string, string, string, ...graph.WitnessEdge)) {
	seen := map[string]bool{}
	for _, apexID := range ownApexes {
		edges, err := g.Edges(ctx, apexID, "out", "dns_record", time.Time{})
		if err != nil {
			continue
		}
		for _, se := range edges {
			if relationRRType(se) != rrTypeSOA || seen[se.ToID] {
				continue
			}
			seen[se.ToID] = true

			server, err := g.GetAsset(ctx, se.ToID)
			if err != nil {
				continue
			}
			name := strings.ToLower(graph.FQDNName(server))
			apex := graph.RegisteredDomain(name)
			if apex == "" || withinAny(name, ownDomains) || isNameServerProvider(name) ||
				providerMailbox(zoneSOA(ctx, g, apexID), ownDomains) {
				continue
			}

			// the registered domains that name the server as their primary
			others, err := g.Edges(ctx, se.ToID, "in", "dns_record", time.Time{})
			if err != nil {
				continue
			}
			zones := map[string]bool{}
			for _, oe := range others {
				if relationRRType(oe) != rrTypeSOA {
					continue
				}
				if zone, err := g.GetAsset(ctx, oe.FromID); err == nil {
					zones[graph.RegisteredDomain(graph.FQDNName(zone))] = true
				}
			}
			if hub.exceeded(len(zones), false) {
				hub.record(name, len(zones), false)
				continue
			}

			add(apex, SigSOAPrimaryServer, "primary server of the organization's zone: "+name,
				witnessOf(se, "FQDN", "FQDN"))
		}
	}
}
