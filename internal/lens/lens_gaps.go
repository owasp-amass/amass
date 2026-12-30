// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/graph"
)

// LensOwnershipGaps finds assets with no documented owner that share
// signals with the subject's controlled assets, scores them, and names the
// one OAM relationship that would record the subject as their owner. It
// proposes; it never writes.
const LensOwnershipGaps = "ownership_gaps"

// Signal kinds, each defined by the attribution of the bridging edge in the
// Open Asset Model.
const (
	// SignalIdentity: an unowned asset shares an attribute value (phone,
	// address, identifier, URL) with a controlled asset, such as another
	// registrant contact with the same phone number.
	SignalIdentity = "identity"
	// SignalHosting: an unowned asset depends on a controlled asset through
	// an infrastructure edge, such as a name resolving into an owned netblock.
	SignalHosting = "hosting"
	// SignalColisting: an unowned asset is listed beside a controlled asset
	// by a shared asset, such as a certificate naming both.
	SignalColisting = "colisting"
)

// Gap bounds.
const (
	// GapMaxShared bounds the buckets of shared values compared at once
	// (duplicates, co-key groups, the attribution merge). Each signal's own
	// hub limit is in its catalog entry (SignalHub); this is also the limit
	// of a signal the catalog gives none.
	GapMaxShared = 50
	GapMaxGains  = 10
)

// Gap decisions.
const (
	GapPropose = "propose"
	GapReview  = "review"
	GapWeak    = "weak"
)

// Signal IDs from the signal catalog (semantics/signals.json).
const (
	sigSharedRegistrant = "shared-registrant-details"
	sigHosting          = "hosting-in-footprint"
	sigColisting        = "certificate-colisting"
	sigSelfHostedDNS    = "self-hosted-dns"
)

// GapSignal is one signal linking a candidate to the subject. Signal is its
// ID in the signal catalog, where its rationale is documented.
type GapSignal struct {
	Signal  string              `json:"signal"`
	Kind    string              `json:"kind"`
	Via     string              `json:"via"`
	Witness []graph.WitnessEdge `json:"witness"`
	// Weight, when set, is this signal's weight, below its catalog weight:
	// a document signal weighs less when it is not first-party or
	// corroborated (DocumentWeight).
	Weight float64 `json:"weight,omitempty"`
	// Contributed marks a strong signal that rests on what assistants
	// contributed; it then scores as supporting (contributionJudge).
	Contributed bool `json:"contributed,omitempty"`
	// Stale marks a strong signal whose evidence is stale: a record it
	// rests on was not seen again when its asset was. It then scores as
	// supporting too (stalenessJudge).
	Stale bool `json:"stale,omitempty"`
	// Declared marks a registry identifier signal one side of which only
	// the organization's own page recorded (markDeclared). It scores as it
	// is, and never lets a merge be applied without a person.
	Declared bool `json:"declared,omitempty"`
	// support, when set, is the evidence a signal rests on in place of its
	// witness chain (a duplicate signal's shared values).
	support signalSupport
}

// Lowered reports whether a strong signal counts as supporting: it rests on
// contributions, or its evidence is stale.
func (s GapSignal) Lowered() bool { return s.Contributed || s.Stale }

// ProposedEdge is an OAM relationship that would record the subject as an
// asset's owner.
type ProposedEdge struct {
	FromID       string `json:"from_id"`
	FromType     string `json:"from_type"`
	From         string `json:"from"`
	Label        string `json:"label"`
	RelationType string `json:"relation_type"`
	ToID         string `json:"to_id"`
	ToType       string `json:"to_type"`
	To           string `json:"to"`
}

// String renders the edge as "ContactRecord x --organization--> Organization y".
func (p ProposedEdge) String() string {
	return fmt.Sprintf("%s %s --%s--> %s %s", p.FromType, p.From, p.Label, p.ToType, p.To)
}

// GapCandidate is an unattributed asset with the signals linking it to the
// subject.
type GapCandidate struct {
	AssetID  string      `json:"asset_id"`
	Type     string      `json:"type"`
	Asset    string      `json:"asset"`
	Signals  []GapSignal `json:"signals"`
	Score    float64     `json:"score"`
	Decision string      `json:"decision"`
	// AutoDecision is the decision without document signals: what may be
	// written without review is decided on it (WithoutDocumentSignals).
	AutoDecision string        `json:"auto_decision,omitempty"`
	Attachment   *ProposedEdge `json:"attachment,omitempty"`
	// Alternatives are other relationships that could record the owner; a
	// reviewer chooses, so such a candidate is never proposed outright.
	Alternatives []ProposedEdge `json:"alternatives,omitempty"`
	// Gains are the assets the attachment would bring under the subject.
	Gains []string `json:"gains,omitempty"`
	// GainAssets are the assets behind Gains, in the same order.
	GainAssets []graph.Asset `json:"-"`
}

// OwnershipGapReport is the result of the ownership-gap lens.
type OwnershipGapReport struct {
	Root      graph.Asset `json:"root"`
	Owner     graph.Asset `json:"owner"`
	Footprint int         `json:"footprint"`
	// Domains are the registered domains in the owner's footprint.
	Domains    []string       `json:"domains,omitempty"`
	Candidates []GapCandidate `json:"candidates"`
	Reads      int            `json:"reads"`
	Truncated  bool           `json:"truncated"`
	Reason     string         `json:"reason,omitempty"`
	// HubSkips are the shared values the signals passed over as too common
	// to be evidence, with the limit that stopped each.
	HubSkips []HubSkip `json:"hub_skips,omitempty"`
	// Undetermined are the assets with signals that were left out because
	// the search for their owner stopped at its step or read limit before
	// reaching one: an inconclusive search is not evidence that no one owns
	// them, so they are neither proposed nor scored.
	Undetermined []UndeterminedOwner `json:"undetermined_owners,omitempty"`
}

// UndeterminedOwner is an asset whose owner search was inconclusive, with
// how many assets the search visited.
type UndeterminedOwner struct {
	AssetID string `json:"asset_id"`
	Type    string `json:"type"`
	Asset   string `json:"asset"`
	Visited int    `json:"visited"`
}

// gapSearch holds one ownership-gap run.
type gapSearch struct {
	w       *lensWalker
	owned   map[string]graph.Asset
	owner   graph.Asset
	ownable map[string]bool
	found   map[string]*GapCandidate
	report  *OwnershipGapReport
	// ranges are the address ranges of the owned netblocks: an address in
	// one is owned even when the netblock has more addresses than the lens
	// reads.
	ranges []netip.Prefix
	// domains are the owned registered domains: a name below one is in the
	// subject's namespace even when no stored edge links it.
	domains []string
	// values searches by value for the signals that need it.
	values ValueSearcher
	// bountyPrograms are the bug-bounty programs already read.
	bountyPrograms map[string]bool
	// ownerNames are the names the subject's organization is known by,
	// read once (knownNames).
	ownerNames []string
	// secTxt are the values the stored security.txt files name, read once
	// (securityTxtValues).
	secTxt *securityTxtNamed
	// shared caches, by asset ID, whether an address or netblock is shared
	// infrastructure (sharedAddress).
	shared map[string]bool
	// judge tells the strong signals that rest on contributions.
	judge *contributionJudge
	ages  *stalenessJudge
	// hubs are the shared values the signals passed over.
	hubs hubSkips
	// ownedTypes counts the footprint's assets by type (ownedCount).
	ownedTypes map[string]int
	// undetermined are the candidates whose owner search was inconclusive.
	undetermined []UndeterminedOwner
}

// SearchOwnershipGaps runs the ownership-gap lens from root, an
// Organization or an asset whose documented owner is used, within the
// default limits.
func SearchOwnershipGaps(ctx context.Context, gr graph.Graph, schema graph.SchemaCatalog, root graph.Asset) (OwnershipGapReport, error) {
	return SearchOwnershipGapsWithin(ctx, gr, schema, root, LensLimits{})
}

// SearchOwnershipGapsWithin runs the ownership-gap lens from root within
// limits.
func SearchOwnershipGapsWithin(ctx context.Context, gr graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits LensLimits) (OwnershipGapReport, error) {
	report := OwnershipGapReport{Root: root, Candidates: []GapCandidate{}}
	if err := limits.Validate(); err != nil {
		return report, err
	}
	meaning := graph.MeaningsOf(schema)
	if schema == nil || meaning == nil {
		return report, errors.New("the ownership-gap lens requires relationship semantics")
	}

	bounded, ok := gr.(graph.BoundedGraph)
	if !ok {
		return report, errors.New("bounded graph reader required")
	}

	counters := &ThirdPartyReport{}
	w := newLensWalker(ctx, gr, bounded, meaning, schema.Relations(), root, counters)
	w.limit(limits)
	w.parent, w.via = map[string]string{}, map[string]graph.Relation{}
	owner := root
	roots := []graph.Asset{root}
	if root.Type != "Organization" {
		owners, err := w.owningOrganizations(root)
		if err != nil {
			return report, err
		}
		if len(owners) == 0 {
			report.Reason = "no documented owner for " + graph.AssetLabel(root)
			return report, nil
		}

		owner = owners[0]
		roots = append(roots, owner)
	}

	report.Owner = owner
	owned, order, err := w.controlledFootprint(roots)
	if err != nil {
		return report, err
	}

	report.Footprint = len(owned)
	g := &gapSearch{w: w, owned: owned, owner: owner, found: map[string]*GapCandidate{}, report: &report,
		ownable: map[string]bool{}, judge: newContributionJudge(w.ctx, w.graph),
		ages: newStalenessJudge(w.ctx, w.graph)}
	for _, t := range OwnedTypes(schema) {
		g.ownable[t] = true
	}
	for _, a := range owned {
		switch a.Type {
		case "Netblock":
			if p, err := netip.ParsePrefix(graph.ContentString(a, "cidr")); err == nil {
				g.ranges = append(g.ranges, p.Masked())
			}
		case "DomainRecord":
			if d := strings.ToLower(strings.TrimSuffix(graph.ContentString(a, "domain"), ".")); strings.Contains(d, ".") {
				g.domains = append(g.domains, d)
			}
		}
	}
	for _, id := range order {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		if w.outOfReads() {
			w.truncate("database read limit")
			break
		}
		if err := g.signalsFrom(owned[id]); err != nil {
			return report, err
		}
	}
	if err := g.privateAddressSignals(order); err != nil {
		return report, err
	}
	if err := g.valueSignals(order); err != nil {
		return report, err
	}
	if err := g.documentSignals(); err != nil {
		return report, err
	}
	if err := g.organizationSignals(); err != nil {
		return report, err
	}
	// Every candidate's controller search advances together, one step read
	// a round for all of them.
	candidates := make([]graph.Asset, 0, len(g.found))
	for _, c := range g.found {
		candidates = append(candidates, w.assets[c.AssetID])
	}
	if err := w.resolveControllers(candidates, g.owned); err != nil {
		return report, err
	}
	for _, c := range g.found {
		if err := g.finish(c); err != nil {
			return report, err
		}
		if c.Decision != "" {
			report.Candidates = append(report.Candidates, *c)
		}
	}

	rank := map[string]int{GapPropose: 0, GapReview: 1, GapWeak: 2}
	sort.Slice(report.Candidates, func(i, j int) bool {
		a, b := report.Candidates[i], report.Candidates[j]
		if rank[a.Decision] != rank[b.Decision] {
			return rank[a.Decision] < rank[b.Decision]
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}

		return a.Asset < b.Asset
	})
	report.Domains = g.domains
	report.HubSkips = g.hubs.sorted()
	sort.Slice(g.undetermined, func(i, j int) bool {
		a, b := g.undetermined[i], g.undetermined[j]
		if a.Asset != b.Asset {
			return a.Asset < b.Asset
		}
		return a.AssetID < b.AssetID
	})
	report.Undetermined = g.undetermined
	report.Reads, report.Truncated = counters.Reads, counters.Truncated
	if counters.Reason != "" {
		report.Reason = counters.Reason
	}

	return report, nil
}
