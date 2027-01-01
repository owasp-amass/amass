// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/explore"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/lens"
	"github.com/owasp-amass/amass/v6/internal/viz"
)

// The families of signals the explorer overlays: the assets not yet
// attributed that signals tie to an organization (the ownership-gap lens),
// its related domains (the horizontal lens) and its related networks (the
// infrastructure lens).
const (
	familyOwnership = "ownership"
	familyDomains   = "domains"
	familyNetworks  = "networks"
)

// maxSignalFindings bounds the findings one overlay gives.
const maxSignalFindings = 300

// signalView is one family of signals for an organization, as the explorer
// overlays it: each finding with its decision, its signals and the stored
// relations the signals rest on.
type signalView struct {
	Org      explore.Node    `json:"org"`
	Family   string          `json:"family"`
	Findings []signalFinding `json:"findings"`
	// Decisions counts the findings by decision.
	Decisions map[string]int `json:"decisions"`
	Truncated bool           `json:"truncated,omitempty"`
	Reason    string         `json:"reason,omitempty"`
}

// signalFinding is one asset signals tie to the organization. ID is the
// stored asset's ID, empty for an asset the lens names that is not stored.
// Nodes and Edges are the witness: the stored assets and relations its
// signals rest on.
type signalFinding struct {
	ID       string         `json:"id,omitempty"`
	Type     string         `json:"type"`
	Name     string         `json:"name"`
	Decision string         `json:"decision"`
	Score    int            `json:"score"`
	Signals  []signalUse    `json:"signals"`
	Nodes    []explore.Node `json:"nodes"`
	Edges    []explore.Edge `json:"edges"`
	Notes    []string       `json:"notes,omitempty"`
	// Tie is what ties one of the organization's own domains to it
	// (lens.OwnTieNamed, OwnTieRegistrant or OwnTieWebsite), and TieHops
	// the stored relations it stands for: no one stored relation does.
	Tie     string `json:"tie,omitempty"`
	TieHops string `json:"tie_hops,omitempty"`
}

// signalUse is one signal of a finding. Lowered says why a strong signal
// counts as supporting (its evidence is stale, it rests on contributions, or
// it was found only through domains admitted without a person). Edges are
// the IDs of the witness relations of this signal, when the lens keeps them
// apart.
type signalUse struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Strength string   `json:"strength,omitempty"`
	Via      string   `json:"via,omitempty"`
	Lowered  string   `json:"lowered,omitempty"`
	Edges    []string `json:"edges,omitempty"`
}

// signalDefinition is a signal as the catalog defines it, for the explorer
// to explain: what it finds, why it counts, what stops it from misfiring
// and when it can still mislead.
type signalDefinition struct {
	Family             string   `json:"family"`
	Title              string   `json:"title"`
	Strength           string   `json:"strength"`
	Kind               string   `json:"kind"`
	Weight             float64  `json:"weight"`
	Tiebreaker         bool     `json:"tiebreaker,omitempty"`
	Finds              string   `json:"finds"`
	Rationale          string   `json:"rationale"`
	Guards             []string `json:"guards,omitempty"`
	CounterIndications []string `json:"counter_indications,omitempty"`
	AssertedBy         string   `json:"asserted_by,omitempty"`
	AssertedReason     string   `json:"asserted_reason,omitempty"`
	Observation        string   `json:"observation,omitempty"`
	StaleAfterDays     int      `json:"stale_after_days,omitempty"`
}

// signalCatalog is every signal of the three families, by ID.
func signalCatalog() map[string]signalDefinition {
	out := map[string]signalDefinition{}
	add := func(family string, list []lens.OwnershipSignal) {
		for _, s := range list {
			if _, ok := out[s.ID]; ok {
				continue
			}
			out[s.ID] = signalDefinition{Family: family, Title: s.Title, Strength: s.Strength, Kind: s.Kind,
				Weight: s.Weight, Tiebreaker: s.Tiebreaker, Finds: s.Finds, Rationale: s.Rationale, Guards: s.Guards,
				CounterIndications: s.CounterIndications, AssertedBy: s.AssertedBy, AssertedReason: s.AssertedReason,
				Observation: s.Observation, StaleAfterDays: s.StaleAfterDays}
		}
	}
	add(familyOwnership, lens.OwnershipSignals())
	add(familyDomains, lens.HorizontalSignals())
	add(familyNetworks, lens.InfrastructureSignals())
	return out
}

// signalTitle is a signal's title in its family's catalog, or its ID.
func signalTitle(family, id string) (string, string) {
	lookup := lens.LookupOwnershipSignal
	switch family {
	case familyDomains:
		lookup = lens.LookupHorizontalSignal
	case familyNetworks:
		lookup = lens.LookupInfrastructureSignal
	}
	if s, ok := lookup(id); ok {
		return s.Title, s.Strength
	}
	return id, ""
}

// witnessOf is the stored assets and relations a list of witness edges
// names, each once.
func witnessOf(ws []graph.WitnessEdge, f *signalFinding) []string {
	var ids []string
	seenNode := map[string]bool{}
	for _, n := range f.Nodes {
		seenNode[n.ID] = true
	}
	seenEdge := map[string]bool{}
	for _, e := range f.Edges {
		seenEdge[e.ID] = true
	}
	node := func(id, typ, label string) {
		if id == "" || seenNode[id] {
			return
		}
		seenNode[id] = true
		f.Nodes = append(f.Nodes, explore.Node{ID: id, Type: typ, Label: label})
	}
	for _, w := range ws {
		if w.EdgeID == "" || w.FromID == "" || w.ToID == "" {
			continue
		}
		node(w.FromID, w.FromType, w.From)
		node(w.ToID, w.ToType, w.To)
		if !slices.Contains(ids, w.EdgeID) {
			ids = append(ids, w.EdgeID)
		}
		if seenEdge[w.EdgeID] {
			continue
		}
		seenEdge[w.EdgeID] = true
		f.Edges = append(f.Edges, explore.Edge{ID: w.EdgeID, From: w.FromID, To: w.ToID, Label: w.Label,
			Type: w.RelationType, Detail: w.Detail})
	}
	return ids
}

// signalOverlay finds one family of signals for an asset's organization
// (the organization itself, or a domain's).
func (v *VizLinks) signalOverlay(ctx context.Context, id, family string) (signalView, error) {
	if v.Runner.Graph == nil || v.Runner.Catalog == nil {
		return signalView{}, errors.New("no database is configured")
	}
	var (
		out signalView
		err error
	)
	switch family {
	case familyOwnership:
		out, err = v.ownershipSignals(ctx, id)
	case familyDomains:
		out, err = v.domainSignals(ctx, id)
	case familyNetworks:
		out, err = v.networkSignals(ctx, id)
	default:
		return signalView{}, fmt.Errorf("no such family of signals: %q (ownership, domains or networks)", family)
	}
	if err != nil {
		return out, err
	}
	out.Family = family
	out.Decisions = map[string]int{}
	if len(out.Findings) > maxSignalFindings {
		out.Findings, out.Truncated = out.Findings[:maxSignalFindings], true
	}
	for _, f := range out.Findings {
		out.Decisions[f.Decision]++
	}
	return out, nil
}

// ownershipSignals are the assets not yet attributed to anyone that signals
// tie to the organization, each with the lens's decision: propose, review or
// weak.
func (v *VizLinks) ownershipSignals(ctx context.Context, id string) (signalView, error) {
	org, _, err := subjectOrganization(ctx, v.Runner.Graph, id)
	if err != nil {
		return signalView{}, err
	}
	r, err := lens.SearchOwnershipGaps(ctx, v.reading(ctx), v.Runner.Catalog, org)
	if err != nil {
		return signalView{}, err
	}

	out := signalView{Org: explore.NodeOf(org), Findings: []signalFinding{}, Reason: r.Reason}
	out.Truncated = r.Truncated
	for _, c := range r.Candidates {
		f := signalFinding{ID: c.AssetID, Type: c.Type, Name: c.Asset, Decision: c.Decision,
			Score: int(math.Round(c.Score * 100)), Nodes: []explore.Node{}, Edges: []explore.Edge{}}
		for _, s := range c.Signals {
			title, strength := signalTitle(familyOwnership, s.Signal)
			use := signalUse{ID: s.Signal, Title: title, Strength: strength, Via: s.Via}
			switch {
			case s.Stale:
				use.Lowered = "stale"
			case s.Contributed:
				use.Lowered = "contributed"
			}
			use.Edges = witnessOf(s.Witness, &f)
			f.Signals = append(f.Signals, use)
		}
		if c.Attachment != nil {
			f.Notes = append(f.Notes, "Would be recorded as: "+c.Attachment.String())
		}
		if len(c.Alternatives) > 0 {
			f.Notes = append(f.Notes, fmt.Sprintf("%d other relationships could record who it belongs to: a reviewer chooses",
				len(c.Alternatives)))
		}
		if len(c.Gains) > 0 {
			f.Notes = append(f.Notes, "Would bring under the organization: "+strings.Join(c.Gains, ", "))
		}
		out.Findings = append(out.Findings, f)
	}
	return out, nil
}

// domainSignals are the organization's related domains, each in its ring
// (in scope, admitted, candidate, rejected) as the correlation view places
// it, with the signals and the relations that found it.
func (v *VizLinks) domainSignals(ctx context.Context, id string) (signalView, error) {
	org, report, expansions, err := correlationReport(ctx, v.shared(ctx), v.Journal, id)
	if err != nil {
		return signalView{}, err
	}
	nodes, _ := viz.CorrelationGraph(org, report, expansions)
	ring := map[string]viz.Node{}
	for _, n := range nodes {
		ring[strings.ToLower(n.Label)] = n
	}

	out := signalView{Org: explore.NodeOf(org), Findings: []signalFinding{}, Reason: report.Truncated}
	out.Truncated = report.Truncated != ""
	resolver, _ := v.Runner.Graph.(graph.AssetResolver)
	seen := map[string]bool{}
	for _, d := range report.Domains {
		name := strings.ToLower(d.Domain)
		seen[name] = true
		n := ring[name]
		f := signalFinding{Type: "FQDN", Name: d.Domain, Decision: n.Ring, Score: d.Confidence,
			Nodes: []explore.Node{}, Edges: []explore.Edge{}}
		if f.Decision == "" {
			f.Decision = viz.RingCandidate
		}
		if f.Decision == viz.RingInScope {
			f.Tie, f.TieHops = report.OwnTie, lens.OwnTieHops[report.OwnTie]
		}
		f.ID = storedFQDN(ctx, resolver, d.Domain)
		witnessOf(d.Witness, &f)
		for _, sid := range d.SignalIDs {
			title, strength := signalTitle(familyDomains, sid)
			use := signalUse{ID: sid, Title: title, Strength: strength}
			switch {
			case slices.Contains(d.StaleSignals, sid):
				use.Lowered = "stale"
			case slices.Contains(d.ContributedSignals, sid):
				use.Lowered = "contributed"
			case slices.Contains(d.UnvettedSignals, sid):
				use.Lowered = "unvetted"
			}
			f.Signals = append(f.Signals, use)
		}
		if d.Benched != "" {
			f.Notes = append(f.Notes, "Benched: "+d.Benched)
		}
		if d.UnvettedOnly {
			f.Notes = append(f.Notes, "Found only through domains admitted without a person: it waits for one")
		}
		if d.AdmissionReason != "" {
			f.Notes = append(f.Notes, d.AdmissionReason)
		}
		out.Findings = append(out.Findings, f)
	}
	// the domains in scope already are drawn too, in their ring
	for _, n := range nodes {
		name := strings.ToLower(n.Label)
		if n.Ring != viz.RingInScope || seen[name] {
			continue
		}
		seen[name] = true
		out.Findings = append(out.Findings, signalFinding{ID: storedFQDN(ctx, resolver, n.Label), Type: "FQDN",
			Name: n.Label, Decision: n.Ring, Score: n.Score, Signals: []signalUse{}, Nodes: []explore.Node{},
			Edges: []explore.Edge{}, Notes: []string{"A domain of the organization"},
			Tie: report.OwnTie, TieHops: lens.OwnTieHops[report.OwnTie]})
	}
	return out, nil
}

// storedFQDN is the ID of the stored FQDN with the name, or "".
func storedFQDN(ctx context.Context, resolver graph.AssetResolver, name string) string {
	if resolver == nil {
		return ""
	}
	res, err := resolver.ResolveAsset(ctx, graph.AssetSelector{Type: "FQDN", Field: "name", Value: name}, 1)
	if err != nil || len(res.Candidates) == 0 {
		return ""
	}
	return res.Candidates[0].Asset.ID
}

// networkSignals are the netblocks and autonomous systems signals tie to
// the organization: expand when a strong signal justifies adding them to
// scope, review otherwise.
func (v *VizLinks) networkSignals(ctx context.Context, id string) (signalView, error) {
	org, _, err := subjectOrganization(ctx, v.Runner.Graph, id)
	if err != nil {
		return signalView{}, err
	}
	r, err := lens.FindRelatedInfrastructure(ctx, v.reading(ctx), org.ID)
	if err != nil {
		return signalView{}, err
	}
	expand, _ := lens.InfrastructureExpansion(r)
	expanding := map[string]bool{}
	for _, a := range expand {
		expanding[a.AssetType+"\x00"+a.Asset] = true
	}

	out := signalView{Org: explore.NodeOf(org), Findings: []signalFinding{}, Reason: r.Truncated}
	out.Truncated = r.Truncated != ""
	resolver, _ := v.Runner.Graph.(graph.AssetResolver)
	layer := map[string]string{"Netblock": viz.LayerNetwork, "AutonomousSystem": viz.LayerSystem}
	for _, a := range r.Assets {
		f := signalFinding{Type: a.AssetType, Name: a.Asset, Decision: "review", Score: a.Confidence,
			Nodes: []explore.Node{}, Edges: []explore.Edge{}}
		if expanding[a.AssetType+"\x00"+a.Asset] {
			f.Decision = "expand"
		}
		if stored, ok := storedAsset(ctx, resolver, layer[a.AssetType], a.Asset); ok {
			f.ID = stored.ID
		}
		witnessOf(a.Witness, &f)
		for _, sid := range a.SignalIDs {
			title, strength := signalTitle(familyNetworks, sid)
			use := signalUse{ID: sid, Title: title, Strength: strength}
			if slices.Contains(a.ContributedSignals, sid) {
				use.Lowered = "contributed"
			}
			f.Signals = append(f.Signals, use)
		}
		if len(a.Listed) > 0 {
			f.Notes = append(f.Notes, "Listed as hijacked or rogue address space by "+strings.Join(a.Listed, ", "))
		}
		out.Findings = append(out.Findings, f)
	}
	return out, nil
}
