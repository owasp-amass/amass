// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package viz

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// correlated is one domain of the correlation view.
type correlated struct {
	ring    string
	score   int
	signals []string
	at      time.Time
}

// CorrelationGraph draws an organization's horizontal correlation: the
// organization in the middle; its own domains (in scope); the domains the
// scored expansion admitted; the candidates left for review, and the ones
// the related-domains lens finds that no run has weighed yet; and the
// candidates rejected or retracted. Each domain is tied to the organization
// by one edge for each signal that found it; its own domains by one edge
// each, whatever of its signals they match, named by what ties them
// (report.OwnTie: in scope, registrant or website). That edge stands for
// several stored relations, or none, so it is Derived, its Title the stored
// relations (lens.OwnTieHops).
//
// report is the related-domains lens for the organization; expansions are
// the review journal's scope expansions (the latest record of each), of
// which those of this organization's domains are drawn.
func CorrelationGraph(org graph.Asset, report lens.RelatedDomainsReport,
	expansions []review.ScopeExpansion) ([]Node, []Edge) {
	domains := map[string]*correlated{}
	get := func(d string) *correlated {
		d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if d == "" {
			return nil
		}
		c, ok := domains[d]
		if !ok {
			c = &correlated{}
			domains[d] = c
		}
		return c
	}

	for _, d := range report.OwnDomains {
		if c := get(d); c != nil {
			c.ring = RingInScope
		}
	}

	name := strings.ToLower(graph.ContentString(org, "name"))
	for _, e := range expansions {
		if e.Kind() != review.DefaultScopeAssetType || (e.OrgID != org.ID && strings.ToLower(e.Org) != name) {
			continue
		}
		ring := expansionRing(e.Status)
		c := get(e.Asset)
		if ring == "" || c == nil || c.ring == RingInScope {
			// a domain in scope stays there, drawn as the organization's own
			continue
		}
		c.signals = union(c.signals, e.SignalIDs)
		c.score = max(c.score, e.Confidence)
		// the latest decision places it
		if c.ring == "" || !e.At.Before(c.at) {
			c.ring, c.at = ring, e.At
		}
	}

	for _, d := range report.Domains {
		c := get(d.Domain)
		// The organization's own domains match its own signals (the same
		// analytics ID, the same favicon): they are drawn as its own, not
		// as found by those signals.
		if c == nil || c.ring == RingInScope {
			continue
		}
		c.signals = union(c.signals, d.SignalIDs)
		c.score = max(c.score, d.Confidence)
		if c.ring == "" {
			c.ring = RingCandidate
		}
	}

	names := make([]string, 0, len(domains))
	for d := range domains {
		names = append(names, d)
	}
	order := map[string]int{}
	for i, r := range Rings {
		order[r] = i
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := domains[names[i]], domains[names[j]]
		if order[a.ring] != order[b.ring] {
			return order[a.ring] < order[b.ring]
		}
		return names[i] < names[j]
	})

	label := graph.AssetLabel(org)
	nodes := []Node{{ID: 0, Type: org.Type, Label: label, Title: "Organization: " + label, Ring: RingOrganization}}
	tie, hops := report.OwnTie, lens.OwnTieHops[report.OwnTie]
	if tie == "" {
		tie, hops = "its domain", "what ties it is not known"
	}
	var edges []Edge
	for _, d := range names {
		c := domains[d]
		i := len(nodes)
		title := fmt.Sprintf("%s: %s", strings.ReplaceAll(c.ring, "_", " "), d)
		if len(c.signals) > 0 {
			title += " — " + strings.Join(c.signals, ", ")
		}
		nodes = append(nodes, Node{ID: i, Type: review.DefaultScopeAssetType, Label: d, Title: title, Ring: c.ring,
			Score: c.score})
		if len(c.signals) == 0 {
			edges = append(edges, Edge{From: 0, To: i, Label: tie, Title: hops, Derived: true})
			continue
		}
		for _, s := range c.signals {
			edges = append(edges, Edge{From: 0, To: i, Label: s, Title: s, Kind: s})
		}
	}

	return nodes, edges
}

// expansionRing is the ring a scope expansion's status places its domain
// in, or "" for one that no longer stands (superseded).
func expansionRing(status string) string {
	switch status {
	case review.ProposalApplied:
		return RingAdmitted
	case review.ProposalPending:
		return RingCandidate
	case review.ProposalRejected, review.ProposalRetracted:
		return RingRejected
	}
	return ""
}

// union returns a with the members of b it lacks, sorted.
func union(a, b []string) []string {
	for _, s := range b {
		if s != "" && !slices.Contains(a, s) {
			a = append(a, s)
		}
	}
	sort.Strings(a)
	return a
}

// MermaidCorrelation draws the correlation view by ring: one box per ring
// with how many domains it holds, and one arrow from the organization to a
// ring per signal, with how many of the ring's domains the signal found.
func MermaidCorrelation(nodes []Node, edges []Edge) string {
	if len(nodes) == 0 {
		return ""
	}

	counts := map[string]int{}
	for _, n := range nodes[1:] {
		counts[n.Ring]++
	}
	type link struct{ kind, ring string }
	links := map[link]int{}
	for _, e := range edges {
		if !validEdge(e, len(nodes)) {
			continue
		}
		links[link{e.Label, nodes[e.To].Ring}]++
	}

	var b strings.Builder
	b.WriteString("flowchart LR\n")
	fmt.Fprintf(&b, "  org[\"%s\"]\n", safe(nodes[0].Label))
	for _, r := range Rings[1:] {
		if counts[r] > 0 {
			fmt.Fprintf(&b, "  %s[\"%s (%d)\"]\n", r, strings.ReplaceAll(r, "_", " "), counts[r])
		}
	}
	keys := make([]link, 0, len(links))
	for k := range links {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].ring != keys[j].ring {
			return slices.Index(Rings, keys[i].ring) < slices.Index(Rings, keys[j].ring)
		}
		return keys[i].kind < keys[j].kind
	})
	for _, k := range keys {
		fmt.Fprintf(&b, "  org -->|\"%s (%d)\"| %s\n", safe(k.kind), links[k], k.ring)
	}

	return b.String()
}
