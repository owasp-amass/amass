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

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/registrant"
	"github.com/owasp-amass/amass/v6/internal/semantics"
)

// Infrastructure correlation associates more netblocks and autonomous systems
// with a target organization, the IP-space counterpart of the horizontal
// related-domains lens. This read-only lens surfaces the netblocks and ASes the
// infrastructure signals tie to an organization, each with the evidence and a
// confidence, for a person (or the scored scope-expansion) to decide on — it
// never grows scope itself (ai-design-principles.md, principles 10 & 13).
//
// The signals, each from a Regional Internet Registry registration already in
// the Asset Database:
//   - shared netblock registrant organization: a netblock whose IPNetRecord
//     registration names the organization;
//   - shared AS registrant organization: an autonomous system whose AutnumRecord
//     registration names the organization.
//
// A WHOIS privacy proxy or a placeholder organization is shared by many
// unrelated registrations, so such a subject is never correlated on.

// asnSmallNetblocks is the most prefixes an organization's AS may announce
// for its announcements to be the strong small-AS signal: an enterprise or
// campus network announces a handful, a transit or hosting network many.
const asnSmallNetblocks = 32

// InfrastructureAsset is a netblock or autonomous system an infrastructure
// signal ties to the subject organization, with the evidence and confidence
// behind it. AssetType is the OAM type ("Netblock" or "AutonomousSystem") and
// Asset its key (a CIDR, or an AS number).
type InfrastructureAsset struct {
	AssetType  string              `json:"asset_type"`
	Asset      string              `json:"asset"`
	Confidence int                 `json:"confidence"`
	Signals    []string            `json:"signals"`
	SignalIDs  []string            `json:"signal_ids,omitempty"`
	Witness    []graph.WitnessEdge `json:"witness,omitempty"`
	// ContributedSignals are the strong signals among SignalIDs that rest
	// on what assistants contributed; they score as supporting
	// (contributionJudge).
	ContributedSignals []string `json:"contributed_signals,omitempty"`
	// Listed names the feeds of hijacked or rogue address space that list
	// the netblock: whatever its signals, it is only proposed for review.
	Listed []string `json:"listed,omitempty"`
}

// RelatedInfrastructureReport is the result of an infrastructure-correlation
// search for one organization.
type RelatedInfrastructureReport struct {
	OrgID     string                `json:"org_id"`
	Org       string                `json:"org"`
	Assets    []InfrastructureAsset `json:"assets"`
	Truncated string                `json:"truncated,omitempty"`
}

// FindRelatedInfrastructure finds the netblocks and autonomous systems the
// infrastructure signals tie to an organization, read-only. It returns nothing
// for a privacy proxy or a placeholder organization (principle 8). Every
// registration that names the organization counts as its own: a caller that
// knows which records speak for a scope uses FindRelatedInfrastructureVouched.
func FindRelatedInfrastructure(ctx context.Context, g graph.Graph, orgID string) (RelatedInfrastructureReport, error) {
	return FindRelatedInfrastructureVouched(ctx, g, orgID, nil)
}

// FindRelatedInfrastructureVouched is FindRelatedInfrastructure for a caller
// that knows which contact records speak for the scope (speaks, by contact
// record ID), such as a session. A registration counts as the
// organization's only when its registrant contact is one of those or
// shares an address, a phone number or a mail domain with one; any other
// is listed on its name alone, for review (infrastructure_vouched.go).
func FindRelatedInfrastructureVouched(ctx context.Context, g graph.Graph, orgID string,
	speaks func(contactID string) bool) (RelatedInfrastructureReport, error) {
	g = graph.Cached(g)
	org, err := g.GetAsset(ctx, orgID)
	if err != nil {
		return RelatedInfrastructureReport{}, err
	}
	if org.Type != "Organization" {
		return RelatedInfrastructureReport{}, fmt.Errorf("%s is not an Organization", orgID)
	}

	name := graph.ContentString(org, "name")
	report := RelatedInfrastructureReport{OrgID: orgID, Org: name}
	if name == "" || registrant.IsPrivacyProxyName(name) || semantics.IsPlaceholderOrganization(name) {
		return report, nil
	}

	acc := map[string]*InfrastructureAsset{}
	witnesses := signalWitnesses{}
	add := func(assetType, asset, signalID, signal string, witness ...graph.WitnessEdge) {
		asset = strings.ToLower(strings.TrimSpace(asset))
		if asset == "" {
			return
		}
		key := assetType + "\x00" + asset
		a, ok := acc[key]
		if !ok {
			a = &InfrastructureAsset{AssetType: assetType, Asset: asset}
			acc[key] = a
		}
		if !slices.Contains(a.SignalIDs, signalID) {
			a.SignalIDs = append(a.SignalIDs, signalID)
		}
		if !slices.Contains(a.Signals, signal) {
			a.Signals = append(a.Signals, signal)
		}
		a.Witness = append(a.Witness, witness...)
		witnesses.add(key, signalID, witness)
	}

	contacts, err := g.Edges(ctx, orgID, "in", "organization", time.Time{})
	if err != nil {
		return report, err
	}
	vouched, err := vouchedContacts(ctx, g, contacts, speaks)
	if err != nil {
		return report, err
	}
	// the organization's autonomous systems and netblocks found below, for
	// the routing security signals that start from them
	ownAS := map[string]graph.WitnessEdge{}
	ownASNumbers := map[string]bool{}
	ownNetblocks := map[string]bool{}
	// the organization's registered domains, whose names' networks may be
	// named for them
	var ownApexes []string

	ipnetSig := "shared netblock registrant organization: " + name
	asnSig := "shared AS registrant organization: " + name
	ipnetNameSig := "netblock registered to an organization named " + name + ", with nothing else in common"
	asnNameSig := "AS registered to an organization named " + name + ", with nothing else in common"
	announceSig := "announced by an AS of: " + name
	orgWitness := func(ce graph.Relation) graph.WitnessEdge {
		return graph.WitnessEdge{EdgeID: ce.ID, Label: "organization", RelationType: ce.Type,
			FromID: ce.FromID, FromType: "ContactRecord", ToID: ce.ToID, ToType: "Organization", To: name}
	}

	peeringSig := "AS operator organization in PeeringDB: " + name
	// ownedAS records an autonomous system of the organization, reached by
	// asW, and scores the netblocks it announces (announcement is operation,
	// not registration, so they are supporting unless the AS is small).
	ownedAS := func(asID string, asW graph.WitnessEdge) {
		ownAS[asID] = asW
		if as, err := g.GetAsset(ctx, asID); err == nil {
			ownASNumbers["AS"+graph.ContentString(as, "number")] = true
		}
		anns, err := g.Edges(ctx, asID, "out", "announces", time.Time{})
		if err != nil {
			return
		}
		annSigID, annLabel := SigASNAnnouncedNetblock, announceSig
		if len(anns) <= asnSmallNetblocks {
			annSigID = SigSmallASNAnnounced
			annLabel = fmt.Sprintf("announced by an AS of %s that announces %d prefixes", name, len(anns))
		}
		for _, ann := range anns {
			nb, err := g.GetAsset(ctx, ann.ToID)
			if err != nil {
				continue
			}
			ownNetblocks[ann.ToID] = true
			annW := graph.WitnessEdge{EdgeID: ann.ID, Label: "announces", RelationType: ann.Type,
				FromID: ann.FromID, FromType: "AutonomousSystem", ToID: ann.ToID, ToType: "Netblock"}
			add("Netblock", graph.ContentString(nb, "cidr"), annSigID, annLabel, asW, annW)
		}
	}

	for _, ce := range contacts {
		// IPNetRecord / AutnumRecord --registrant_contact--> ContactRecord.
		records, err := g.Edges(ctx, ce.FromID, "in", "registrant_contact", time.Time{})
		if err != nil {
			return report, err
		}
		for _, re := range records {
			rec, err := g.GetAsset(ctx, re.FromID)
			if err != nil {
				continue
			}
			// a registration that shares only the organization's name is
			// listed on the name, and nothing is reached through it
			if !vouched[ce.FromID] {
				w := graph.WitnessEdge{EdgeID: re.ID, Label: "registrant_contact", RelationType: re.Type,
					FromID: re.FromID, FromType: rec.Type, ToID: re.ToID, ToType: "ContactRecord"}
				switch rec.Type {
				case "IPNetRecord":
					add("Netblock", graph.ContentString(rec, "cidr"), SigIPNetRegistrantName, ipnetNameSig,
						w, orgWitness(ce))
				case "AutnumRecord":
					add("AutonomousSystem", graph.ContentString(rec, "number"), SigASNRegistrantName, asnNameSig,
						w, orgWitness(ce))
				}
				continue
			}
			switch rec.Type {
			case "IPNetRecord":
				w := graph.WitnessEdge{EdgeID: re.ID, Label: "registrant_contact", RelationType: re.Type,
					FromID: re.FromID, FromType: "IPNetRecord", ToID: re.ToID, ToType: "ContactRecord"}
				add("Netblock", graph.ContentString(rec, "cidr"), SigIPNetRegistrantOrg, ipnetSig,
					w, orgWitness(ce))
				if nbs, err := g.Edges(ctx, re.FromID, "in", "registration", time.Time{}); err == nil {
					for _, ne := range nbs {
						ownNetblocks[ne.FromID] = true
					}
				}
			case "DomainRecord":
				// the mail senders the organization's domains declare
				apexes, err := g.Edges(ctx, re.FromID, "in", "registration", time.Time{})
				if err != nil {
					continue
				}
				for _, ae := range apexes {
					ownApexes = append(ownApexes, ae.FromID)
					spfRanges(ctx, g, ae.FromID, name, add)
				}
			case "AutnumRecord":
				w := graph.WitnessEdge{EdgeID: re.ID, Label: "registrant_contact", RelationType: re.Type,
					FromID: re.FromID, FromType: "AutnumRecord", ToID: re.ToID, ToType: "ContactRecord"}
				add("AutonomousSystem", graph.ContentString(rec, "number"), SigASNRegistrantOrg, asnSig,
					w, orgWitness(ce))
				// Corroboration: netblocks the organization's AS announces.
				// AutonomousSystem --registration--> AutnumRecord, so the AS is
				// reached by the incoming registration edge; its announced
				// prefixes are a supporting signal (announcement is operation,
				// not registration).
				ases, err := g.Edges(ctx, re.FromID, "in", "registration", time.Time{})
				if err != nil {
					continue
				}
				for _, ae := range ases {
					ownedAS(ae.FromID, graph.WitnessEdge{EdgeID: ae.ID, Label: "registration",
						RelationType: ae.Type, FromID: ae.FromID, FromType: "AutonomousSystem", ToID: ae.ToID,
						ToType: "AutnumRecord"})
				}
			}
		}

		// AutonomousSystem --contact--> ContactRecord: the operator record a
		// network keeps in PeeringDB names the organization.
		operated, err := g.Edges(ctx, ce.FromID, "in", "contact", time.Time{})
		if err != nil {
			return report, err
		}
		for _, oe := range operated {
			as, err := g.GetAsset(ctx, oe.FromID)
			if err != nil || as.Type != "AutonomousSystem" {
				continue
			}
			w := graph.WitnessEdge{EdgeID: oe.ID, Label: "contact", RelationType: oe.Type, FromID: oe.FromID,
				FromType: "AutonomousSystem", ToID: oe.ToID, ToType: "ContactRecord"}
			if !vouched[ce.FromID] {
				// whoever creates a PeeringDB organization names it
				add("AutonomousSystem", graph.ContentString(as, "number"), SigASNRegistrantName, asnNameSig, w,
					orgWitness(ce))
				continue
			}
			add("AutonomousSystem", graph.ContentString(as, "number"), SigASNPeeringDBOrg, peeringSig, w,
				orgWitness(ce))
			ownedAS(oe.FromID, w)
		}
	}

	routingSecurity(ctx, g, name, ownAS, ownASNumbers, ownNetblocks, add)
	netNameNetworks(ctx, g, ownApexes, add)

	report.Assets = make([]InfrastructureAsset, 0, len(acc))
	judge := newContributionJudge(ctx, g)
	for key, a := range acc {
		a.ContributedSignals = witnesses.contributed(judge, key, a.SignalIDs, LookupInfrastructureSignal)
		a.Confidence, _ = InfrastructureScore(a.SignalIDs, a.ContributedSignals)
		if a.AssetType == "Netblock" {
			if a.Listed, err = hijackListings(ctx, g, witnessNetblocks(ctx, g, a.Witness)...); err != nil {
				return report, err
			}
			if len(a.Listed) > 0 {
				// shown wherever the signals are, so a reviewer sees why
				a.Signals = append(a.Signals, "listed as hijacked or rogue address space by "+
					strings.Join(a.Listed, ", ")+": review only")
			}
		}
		report.Assets = append(report.Assets, *a)
	}
	sort.Slice(report.Assets, func(i, j int) bool {
		if report.Assets[i].AssetType != report.Assets[j].AssetType {
			return report.Assets[i].AssetType < report.Assets[j].AssetType
		}
		return report.Assets[i].Asset < report.Assets[j].Asset
	})
	return report, nil
}

// InfrastructureExpansion partitions a related-infrastructure report into the
// assets a strong signal justifies adding to scope (expand) and corroboration-
// only ones that need review, the same decision as HorizontalExpansion.
func InfrastructureExpansion(r RelatedInfrastructureReport) (expand, needsReview []InfrastructureAsset) {
	for _, a := range r.Assets {
		if _, strong := InfrastructureScore(a.SignalIDs, a.ContributedSignals); strong && len(a.Listed) == 0 {
			expand = append(expand, a)
		} else {
			needsReview = append(needsReview, a)
		}
	}

	return expand, needsReview
}

// FormatRelatedInfrastructureReport renders an infrastructure search for a
// terminal.
func FormatRelatedInfrastructureReport(r RelatedInfrastructureReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Related infrastructure for %s [%s]", r.Org, r.OrgID)
	if r.Truncated != "" {
		fmt.Fprintf(&b, " (truncated: %s)", r.Truncated)
	}
	b.WriteString("\n")
	if len(r.Assets) == 0 {
		b.WriteString("No related infrastructure found.\n")
		return b.String()
	}
	for _, a := range r.Assets {
		fmt.Fprintf(&b, "  %s %s (confidence %d): %s\n", a.AssetType, a.Asset, a.Confidence,
			strings.Join(a.Signals, ", "))
	}

	return b.String()
}

// witnessNetblocks are the Netblock assets a witness chain passes through,
// and those that register the network records it passes through.
func witnessNetblocks(ctx context.Context, g graph.Graph, witness []graph.WitnessEdge) []string {
	var out, records []string
	note := func(typ, id string) {
		switch typ {
		case "Netblock":
			graph.AddUnique(&out, id)
		case "IPNetRecord":
			graph.AddUnique(&records, id)
		}
	}
	for _, w := range witness {
		note(w.FromType, w.FromID)
		note(w.ToType, w.ToID)
	}
	for _, id := range records {
		regs, err := g.Edges(ctx, id, "in", "registration", time.Time{})
		if err != nil {
			continue
		}
		for _, r := range regs {
			graph.AddUnique(&out, r.FromID)
		}
	}
	return out
}
