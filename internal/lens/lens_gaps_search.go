// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// hub is the run's hub check for the signal def's values linked by label in
// direction.
func (g *gapSearch) hub(def OwnershipSignal, label, direction string) hubCheck {
	return g.value(def, edgeSource(label, direction), label)
}

// value is the run's hub check for the signal def's values of src, named
// kind in the report.
func (g *gapSearch) value(def OwnershipSignal, src graph.HubSource, kind string) hubCheck {
	h := SignalHub{Limit: GapMaxShared}
	if def.Params.Hub != nil {
		h = *def.Params.Hub
	}
	return signalHub(g.w.ctx, g.w.graph, h, src, kind, &g.hubs)
}

// fixed is the run's hub check for the signal def's values whose holders no
// relation counts, such as those a property search finds.
func (g *gapSearch) fixed(def OwnershipSignal, kind string) hubCheck {
	h := SignalHub{Limit: GapMaxShared}
	if def.Params.Hub != nil {
		h = *def.Params.Hub
	}
	h.Derived = false
	return signalHub(g.w.ctx, g.w.graph, h, graph.HubSource{}, kind, &g.hubs)
}

// pathTo returns the attribution witness from the subject to an owned asset.
func (g *gapSearch) pathTo(id string) []graph.WitnessEdge {
	return PathWitness(g.w.path(id, g.owned))
}

// add records signal id, found via a route, for candidate a.
func (g *gapSearch) add(a graph.Asset, id, via string, witness []graph.WitnessEdge) {
	if !g.ownable[a.Type] || reverseLookupName(a) {
		return
	}
	if _, mine := g.owned[a.ID]; mine || g.inOwnedRange(a) || g.inOwnedNamespace(a) {
		return
	}

	def, ok := LookupOwnershipSignal(id)
	if !ok {
		return
	}

	c, ok := g.found[a.ID]
	if !ok {
		g.w.assets[a.ID] = a
		c = &GapCandidate{AssetID: a.ID, Type: a.Type, Asset: graph.AssetLabel(a)}
		g.found[a.ID] = c
	}
	for _, s := range c.Signals {
		if s.Signal == id && s.Via == via {
			return
		}
	}

	c.Signals = append(c.Signals, GapSignal{Signal: id, Kind: def.Kind, Via: via, Witness: witness})
}

// inOwnedRange reports whether a is an address inside an owned netblock.
func (g *gapSearch) inOwnedRange(a graph.Asset) bool {
	if a.Type != "IPAddress" {
		return false
	}

	addr, err := netip.ParseAddr(graph.ContentString(a, "address"))
	if err != nil {
		return false
	}
	for _, p := range g.ranges {
		if p.Contains(addr) {
			return true
		}
	}

	return false
}

// inOwnedNamespace reports whether a is a name, or a URL on a name, at or
// below a registered domain the subject owns.
func (g *gapSearch) inOwnedNamespace(a graph.Asset) bool {
	var host string
	switch a.Type {
	case "FQDN":
		host = graph.AssetLabel(a)
	case "URL":
		if u, err := url.Parse(graph.AssetLabel(a)); err == nil {
			host = u.Hostname()
		}
	default:
		return false
	}
	for _, d := range g.domains {
		if HostWithin(host, d) {
			return true
		}
	}

	return false
}

// reverseLookupName reports whether a is a reverse-DNS lookup name
// (in-addr.arpa, RFC 1035; ip6.arpa, RFC 3596): DNS mechanics for an
// address, not an asset anyone owns.
func reverseLookupName(a graph.Asset) bool {
	if a.Type != "FQDN" {
		return false
	}

	name := strings.ToLower(strings.TrimSuffix(graph.AssetLabel(a), "."))
	return strings.HasSuffix(name, ".in-addr.arpa") || strings.HasSuffix(name, ".ip6.arpa")
}

// finish drops candidates another organization controls, then scores the
// rest and finds their attachment edge and gains.
func (g *gapSearch) finish(c *GapCandidate) error {
	a := g.w.assets[c.AssetID]
	ctl, err := g.w.controllerOf(a, g.owned)
	if err != nil {
		return err
	}
	if ctl.own || len(ctl.orgs) > 0 {
		// Documented as controlled (by the subject or another organization):
		// not a gap. Other controllers are partner signals, not proposals.
		return nil
	}
	if ctl.undetermined {
		// The owner search stopped before it could tell: not a gap either.
		g.undetermined = append(g.undetermined, UndeterminedOwner{AssetID: c.AssetID, Type: c.Type, Asset: c.Asset,
			Visited: len(ctl.visited)})
		return nil
	}

	edges, gains, err := g.attachment(a, ctl)
	if err != nil {
		return err
	}
	if len(edges) > 0 {
		c.Attachment, c.Alternatives = &edges[0], edges[1:]
	}

	// The answer names the first gains and counts the rest; scope widening
	// uses the named ones.
	more := 0
	if len(gains) > GapMaxGains {
		more, gains = len(gains)-GapMaxGains, gains[:GapMaxGains]
	}

	c.GainAssets = gains
	for _, v := range gains {
		c.Gains = append(c.Gains, v.Type+" "+graph.AssetLabel(v))
	}
	if more > 0 {
		c.Gains = append(c.Gains, fmt.Sprintf("and %d more", more))
	}

	if err := g.contextSignals(a, c); err != nil {
		return err
	}

	// Only one unambiguous relationship can be proposed outright.
	g.judge.mark(c.Signals, LookupOwnershipSignal)
	g.ages.mark(c.Signals, LookupOwnershipSignal)
	c.Score, c.Decision = ScoreGap(c.Signals, len(edges) == 1)
	_, c.AutoDecision = ScoreGap(WithoutDocumentSignals(c.Signals), len(edges) == 1)
	return nil
}
