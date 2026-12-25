// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/review"
)

// AssetContext describes a stored asset for the person deciding a proposal:
// what it is, what the database relates it to and who recorded it, one line
// each. It returns nothing for an asset it cannot read.
type AssetContext func(id string) []string

// ProposalDetail is one proposal as the person deciding it needs to see it.
type ProposalDetail struct {
	// Kind is the proposal's kind, as proposalKinds names it.
	Kind string
	// Status is the proposal's status in the journal.
	Status string
	// Text is the proposal as the listings show it, with the assets it is
	// about.
	Text string
}

// maxDetailAssets bounds the assets a proposal's detail describes: a name
// proposal decides every record of its name, which can be dozens.
const maxDetailAssets = 6

// ProposalDetailText describes one proposal by ID for the person deciding
// it: the proposal as listed, with its evidence and advice, and each stored
// asset it is about as assets describes it (nil leaves them out). A name
// proposal is shown with the pending proposals of the same name that are
// decided with it.
func ProposalDetailText(j *review.Journal, id string, assets AssetContext) (ProposalDetail, error) {
	if j == nil {
		return ProposalDetail{}, errors.New("no review journal is configured")
	}

	for _, k := range proposalKinds {
		recs, err := k.read(j)
		if err != nil {
			return ProposalDetail{}, err
		}

		var found *record
		var text string
		recs.each(func(r record, t string) {
			if found == nil && r.id == id {
				found, text = &r, t
			}
		})
		if found == nil {
			continue
		}

		entities := found.entities
		if k.name == "name_kind" && found.isPending() {
			if t, ids, err := nameKindGroupText(j, id); err == nil && t != "" {
				text, entities = t, ids
			}
		}

		var b strings.Builder
		b.WriteString(strings.TrimRight(text, "\n"))
		b.WriteString("\n")
		if assets != nil {
			b.WriteString(assetsText(entities, assets))
		}
		return ProposalDetail{Kind: k.name, Status: found.status, Text: b.String()}, nil
	}
	return ProposalDetail{}, fmt.Errorf("no proposal %s in the review journal", id)
}

// nameKindGroupText formats a pending name proposal with the others of its
// name in its field, the proposal first, and returns their records.
func nameKindGroupText(j *review.Journal, id string) (string, []string, error) {
	entries, err := j.NameKindEntries()
	if err != nil {
		return "", nil, err
	}

	i := slices.IndexFunc(entries, func(e review.NameKindEntry) bool { return e.Proposal.ID == id })
	if i < 0 {
		return "", nil, nil
	}
	group := []review.NameKindEntry{entries[i]}
	for _, e := range entries {
		if e.Proposal.ID != id && e.Status == review.ProposalPending && e.Proposal.Group() == entries[i].Proposal.Group() {
			group = append(group, e)
		}
	}

	ids := make([]string, 0, len(group))
	for _, e := range group {
		ids = append(ids, e.Proposal.RecordID)
	}
	return review.FormatNameKindEntries(group), ids, nil
}

// assetsText describes the stored assets a proposal is about, each once.
func assetsText(ids []string, assets AssetContext) string {
	var b strings.Builder
	seen := map[string]bool{}
	shown := 0
	for _, id := range ids {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		if shown == maxDetailAssets {
			fmt.Fprintf(&b, "\n(and %d more assets not described here)\n", countNew(ids, seen))
			break
		}

		lines := assets(id)
		if len(lines) == 0 {
			continue
		}
		if shown == 0 {
			b.WriteString("\nWhat the database holds about the assets it is about:\n")
		}
		shown++
		fmt.Fprintf(&b, "\n  %s\n", lines[0])
		for _, l := range lines[1:] {
			fmt.Fprintf(&b, "    %s\n", l)
		}
	}
	return b.String()
}

// countNew counts the distinct IDs not yet seen, and the one just seen.
func countNew(ids []string, seen map[string]bool) int {
	n, more := 1, map[string]bool{}
	for _, id := range ids {
		if id != "" && !seen[id] && !more[id] {
			more[id] = true
			n++
		}
	}
	return n
}

// ApprovalEffect says what approving a proposal of the kind does, and what
// declining it does, for the approval the user is shown. only and as are
// the review's arguments.
func ApprovalEffect(kind string, only bool, as string) (approve, decline string) {
	decline = "Declining rejects the proposal: nothing is written to the Asset Database, and the rejection is " +
		"recorded in the review journal."
	if approve = fitEffect(as); approve != "" {
		return approve, decline
	}
	switch kind {
	case "ownership":
		approve = "Approving records the relationship shown under \"would record\" in the Asset Database; it can " +
			"be retracted later."
	case "merge":
		approve = "Approving merges the duplicate into the record kept: the duplicate's relationships move to it, " +
			"fields the kept record lacks are filled from it, and the duplicate is deleted. It can be retracted, " +
			"which restores the duplicate."
		if !only {
			approve += " The other pending merges of the same institution listed above are applied with it."
		}
	case "identity":
		approve = "Approving removes the legal identity and the relationships named above from the organization's " +
			"record."
	case "person_named":
		approve = "Approving removes the organization record named above, since it is the person's name."
	case "org_named":
		approve = "Approving converts the person record named above into an organization."
	case "relation":
		approve = "Approving records the relationship shown above in the Asset Database."
	case "name_kind":
		what := "the kind chosen"
		switch as {
		case review.NameKindPerson:
			what = "a person"
		case review.NameKindOrganization:
			what = "an organization"
		}
		approve = fmt.Sprintf("Approving records the name as %s on the record that names it", what)
		decline = "Declining rejects the proposal: the name stays as it is on its record, and the rejection is " +
			"recorded in the review journal"
		if !only {
			approve += ", and on every record listed with it"
			decline += ", for every record listed with it"
		}
		approve += "."
		decline += "."
	case "account":
		approve = "Approving records the account shown above as the organization's."
	case "scope_expansion":
		approve = "Approving adds the asset(s) shown above to the organization's scope, so enumerations collect " +
			"them."
	default:
		approve = "Approving writes the change shown above to the Asset Database."
	}
	return approve, decline
}
