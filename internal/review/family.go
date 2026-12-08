// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// FamilyProposals turns a family report into proposals for review: an
// org_unit relationship from the main organization to each department,
// and a merge of each organization that is the same institution as the
// main one. Affiliates are only reported; nothing records them.
func FamilyProposals(r lens.FamilyReport) ([]OwnershipProposal, []DuplicateProposal) {
	if r.Main == nil {
		return nil, nil
	}

	now := time.Now().UTC()
	main := *r.Main
	mainSite := ""
	for _, m := range r.Members {
		if m.Organization.ID == main.ID {
			mainSite = m.Website
		}
	}
	var units []OwnershipProposal
	var merges []DuplicateProposal
	for _, m := range r.Members {
		if m.Organization.ID == main.ID {
			continue
		}

		evidence := append([]string{"family of " + r.Domain}, m.Evidence...)
		switch m.Relation {
		case lens.FamilyDepartment:
			edge := lens.ProposedEdge{FromID: main.ID, FromType: "Organization", From: graph.AssetLabel(main), Label: "org_unit",
				RelationType: "SimpleRelation", ToID: m.Organization.ID, ToType: "Organization",
				To: graph.AssetLabel(m.Organization)}
			units = append(units, OwnershipProposal{ID: ProposalID(edge), Kind: ProposalKindOrgUnit,
				Owner: graph.AssetLabel(main), OwnerID: main.ID, Asset: graph.AssetLabel(m.Organization),
				AssetID: m.Organization.ID, AssetType: "Organization", Edge: edge, Decision: lens.GapReview,
				Signals: evidence, Evidence: evidence, CreatedAt: now})
		case lens.FamilySame:
			if !m.ByName {
				// A shared address alone is reported, never merged.
				continue
			}
			// the record that publishes the domain's website goes by the
			// name the institution uses now, so a renamed institution's
			// former record is merged into it, not the other way
			survivor, dup := main, m.Organization
			if m.Website != "" && mainSite == "" {
				survivor, dup = m.Organization, main
			}
			merges = append(merges, DuplicateProposal{ID: DuplicateProposalID(survivor, dup),
				Survivor: graph.AssetLabel(survivor), SurvivorID: survivor.ID, Duplicate: graph.AssetLabel(dup), DuplicateID: dup.ID,
				Score: m.Score, Decision: lens.GapReview, Signals: evidence, CreatedAt: now})
		}
	}

	return units, merges
}

// SubmitFamily records in j a family's department and merge proposals not
// already in the journal and returns how many of each it added.
func SubmitFamily(j *Journal, r lens.FamilyReport) (int, int, error) {
	units, merges := FamilyProposals(r)
	addedUnits, err := j.SubmitOwnership(units)
	if err != nil {
		return 0, 0, fmt.Errorf("record department proposals: %w", err)
	}

	addedMerges, err := j.SubmitDuplicates(merges)
	if err != nil {
		return len(addedUnits), 0, fmt.Errorf("record merge proposals: %w", err)
	}

	return len(addedUnits), len(addedMerges), nil
}

// AdmittedFamilyProposals turns the family of a domain the scope expansion
// admitted for an organization into org_unit proposals for review. It is
// read only when the family's main organization is the one the domain was
// admitted for (admittedFor names it by ID or by name). Its departments are
// proposed as FamilyProposals proposes them, and so is each affiliate that
// publishes the domain as its official website: an organization whose own
// site is a domain the organization holds is one of its units, such as a
// college's radio station. No merge is proposed: an admitted domain's family
// is a step further from what the run was given, and a merge, once
// approved, joins a whole institution's records.
func AdmittedFamilyProposals(r lens.FamilyReport, admittedForID, admittedFor string) []OwnershipProposal {
	if r.Main == nil || (r.Main.ID != admittedForID && !strings.EqualFold(graph.AssetLabel(*r.Main), admittedFor)) {
		return nil
	}

	adapted := r
	adapted.Members = make([]lens.FamilyMember, 0, len(r.Members))
	for _, m := range r.Members {
		switch {
		case m.Relation == lens.FamilyAffiliate && websiteOn(m.Website, r.Domain):
			m.Relation = lens.FamilyDepartment
			m.Evidence = append(append([]string(nil), m.Evidence...), fmt.Sprintf(
				"publishes %s as its official website, a domain admitted for %s", m.Website, admittedFor))
		case m.Relation == lens.FamilySame && m.Organization.ID != r.Main.ID:
			// no merges from an admitted domain's family
			continue
		}
		adapted.Members = append(adapted.Members, m)
	}

	units, _ := FamilyProposals(adapted)
	return units
}

// websiteOn reports whether a website's host is the registered domain or
// one of its names.
func websiteOn(website, domain string) bool {
	u, err := url.Parse(strings.TrimSpace(website))
	if err != nil || u.Hostname() == "" || domain == "" {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	domain = strings.ToLower(domain)
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// SubmitAdmittedFamily records in j the org_unit proposals of an admitted
// domain's family (AdmittedFamilyProposals) not already in the journal and
// returns how many it added.
func SubmitAdmittedFamily(j *Journal, r lens.FamilyReport, admittedForID, admittedFor string) (int, error) {
	added, err := j.SubmitOwnership(AdmittedFamilyProposals(r, admittedForID, admittedFor))
	if err != nil {
		return 0, fmt.Errorf("record department proposals: %w", err)
	}
	return len(added), nil
}
