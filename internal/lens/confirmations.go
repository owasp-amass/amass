// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// confirmations adds, to the candidates the other signals found, the two
// signals that both sides assert because the organization's side answered a
// question about the candidate: one of its name servers answers for the
// candidate's zone with authority (SigZoneOnOwnServer), and one of its
// domains publishes the record that accepts the candidate's DMARC reports
// (SigDMARCAccepted). The DNS plugin asks both questions while a candidate
// is examined and keeps each answer as a property of the candidate's own
// name (graph.ZoneAnsweredByProp, graph.DMARCAcceptedByProp). An answer
// counts only with the candidate's own record beside it, its NS record to
// that server or its DMARC reference to that domain, which is the witness;
// so a property by itself, which carries no source, confirms nothing. They
// propose no domain. A graph that cannot look a name up confirms nothing.
//
// It returns, by relation label, the names below the organization's
// domains that a candidate's own mail policy refers to (its SPF record's
// include:_spf.example.com, its DMARC record's address at
// mail.example.com), for the caller to pivot from: the pivots from the
// organization's apex names (ownApexes) do not reach them.
func confirmations(ctx context.Context, g graph.Graph, candidates map[string]*HorizontalDomain,
	ownDomains, ownApexes []string, add func(string, string, string, ...graph.WitnessEdge)) map[string][]string {
	below := map[string][]string{}
	resolver, ok := g.(graph.AssetResolver)
	if !ok || len(ownDomains) == 0 {
		return below
	}

	domains := make([]string, 0, len(candidates))
	for d := range candidates {
		if !slices.Contains(ownDomains, d) {
			domains = append(domains, d)
		}
	}
	sort.Strings(domains)

	for _, domain := range domains {
		res, err := resolver.ResolveAsset(ctx, graph.AssetSelector{Type: "FQDN", Field: "name", Value: domain}, 2)
		if err != nil {
			continue
		}
		for _, c := range res.Candidates {
			if !strings.EqualFold(graph.FQDNName(c.Asset), domain) {
				continue
			}
			evidence, err := g.Evidence(ctx, c.Asset.ID, graph.MaxEdgeRead)
			if err != nil {
				continue
			}
			for _, server := range hostValues(evidence, graph.ZoneAnsweredByProp) {
				if !withinAny(server, ownDomains) {
					continue
				}
				if w, ok := edgeToName(ctx, g, c.Asset.ID, "dns_record", server, RRTypeNS); ok {
					add(domain, SigZoneOnOwnServer, "zone answered by the organization's name server: "+server, w)
				}
			}
			for _, receiver := range hostValues(evidence, graph.DMARCAcceptedByProp) {
				if !withinAny(receiver, ownDomains) {
					continue
				}
				if w, ok := edgeToName(ctx, g, c.Asset.ID, relDMARCReportsTo, receiver, 0); ok {
					add(domain, SigDMARCAccepted, "DMARC reports accepted by the organization's domain: "+receiver, w)
				}
			}
			for _, label := range []string{relDMARCReportsTo, relSPFAuthorizes} {
				for _, id := range namesBelow(ctx, g, c.Asset.ID, label, ownDomains) {
					if !slices.Contains(ownApexes, id) && !slices.Contains(below[label], id) {
						below[label] = append(below[label], id)
					}
				}
			}
		}
	}
	return below
}

// The relations a domain's mail policy gives: where its DMARC reports go,
// and what its SPF record authorizes.
const (
	relDMARCReportsTo = "dmarc_reports_to"
	relSPFAuthorizes  = "spf_authorizes"
)

// namesBelow returns the IDs of the names inside the organization's
// domains that the asset's relations with the label lead to.
func namesBelow(ctx context.Context, g graph.Graph, id, label string, ownDomains []string) []string {
	edges, err := g.Edges(ctx, id, "out", label, time.Time{})
	if err != nil {
		return nil
	}

	var out []string
	for _, e := range edges {
		if to, err := g.GetAsset(ctx, e.ToID); err == nil && to.Type == "FQDN" &&
			withinAny(graph.FQDNName(to), ownDomains) {
			out = append(out, e.ToID)
		}
	}
	return out
}

// edgeToName finds the asset's outgoing edge with the label to the FQDN
// named name, of the DNS record type when rrType is not zero, and returns
// it as a witness.
func edgeToName(ctx context.Context, g graph.Graph, id, label, name string, rrType int) (graph.WitnessEdge, bool) {
	edges, err := g.Edges(ctx, id, "out", label, time.Time{})
	if err != nil {
		return graph.WitnessEdge{}, false
	}
	for _, e := range edges {
		if rrType != 0 && relationRRType(e) != rrType {
			continue
		}
		to, err := g.GetAsset(ctx, e.ToID)
		if err != nil || to.Type != "FQDN" || !strings.EqualFold(graph.FQDNName(to), name) {
			continue
		}
		return graph.WitnessEdge{EdgeID: e.ID, Label: label, RelationType: e.Type, FromID: e.FromID,
			FromType: "FQDN", ToID: e.ToID, ToType: "FQDN", To: graph.FQDNName(to)}, true
	}
	return graph.WitnessEdge{}, false
}

// hostValues returns the host names an asset's stored simple properties
// named name hold, in lower case without a trailing dot, each once, sorted.
func hostValues(evidence []graph.Evidence, name string) []string {
	var out []string
	for _, v := range propertyValues(evidence, name) {
		if v = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(v), ".")); v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}
