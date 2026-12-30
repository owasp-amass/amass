// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/lens"
)

// DuplicateEntries lists the journal's merge proposals, pending first,
// then by score.
func (j *Journal) DuplicateEntries() ([]DuplicateEntry, error) {
	state, err := j.DuplicateState()
	if err != nil {
		return nil, err
	}

	out := make([]DuplicateEntry, 0, len(state))
	for _, e := range state {
		out = append(out, *e)
	}

	sort.Slice(out, func(a, b int) bool {
		pa, pb := out[a].Status == ProposalPending, out[b].Status == ProposalPending
		if pa != pb {
			return pa
		}
		if out[a].Proposal.Score != out[b].Proposal.Score {
			return out[a].Proposal.Score > out[b].Proposal.Score
		}

		return out[a].Proposal.ID < out[b].Proposal.ID
	})
	return out, nil
}

// InstitutionMerges returns the IDs of the pending organization merge
// proposals that join orgID's records into one institution: those of the
// pending merges linked to it, directly or through another record, sorted.
// Approving one merge approves them with it (amass review approve, unless
// -only).
func InstitutionMerges(j *Journal, orgID string) []string {
	state, err := j.DuplicateState()
	if err != nil {
		return nil
	}
	return institutionMerges(state, orgID)
}

func institutionMerges(state map[string]*DuplicateEntry, orgID string) []string {
	parent := map[string]string{}
	var root func(string) string
	root = func(id string) string {
		p, ok := parent[id]
		if !ok || p == id {
			return id
		}
		r := root(p)
		parent[id] = r
		return r
	}
	var pending []*DuplicateEntry
	for id, e := range state {
		p := e.Proposal
		if e.Status != ProposalPending || IsPersonMerge(id) || p.SurvivorID == "" || p.DuplicateID == "" {
			continue
		}
		// a department or an affiliate waits for its own answer
		if best := lens.BestFit(p.Duplicate, p.Survivor, p.SignalIDs); best != "" && best != lens.FitSame {
			continue
		}
		pending = append(pending, e)
		if a, b := root(p.DuplicateID), root(p.SurvivorID); a != b {
			parent[a] = b
		}
	}
	var out []string
	for _, e := range pending {
		if root(e.Proposal.SurvivorID) == root(orgID) {
			out = append(out, e.Proposal.ID)
		}
	}
	sort.Strings(out)
	return out
}

// FormatDuplicateEntries renders merge proposals for review.
func FormatDuplicateEntries(entries []DuplicateEntry) string {
	if len(entries) == 0 {
		return "No merge proposals in the journal.\n"
	}

	byID := make(map[string]*DuplicateEntry, len(entries))
	for i := range entries {
		byID[entries[i].Proposal.ID] = &entries[i]
	}

	var b strings.Builder
	for i, e := range entries {
		if i > 0 {
			b.WriteString("\n")
		}

		p := e.Proposal
		fmt.Fprintf(&b, "%s  %s (%s, score %.2f)\n", p.ID, strings.ToUpper(e.Status), p.Decision, p.Score)
		fmt.Fprintf(&b, "  merge %s [%s] into %s [%s]\n", p.Duplicate, p.DuplicateID, p.Survivor, p.SurvivorID)
		if e.Status == ProposalPending && !IsPersonMerge(p.ID) {
			if more := slices.DeleteFunc(institutionMerges(byID, p.SurvivorID),
				func(id string) bool { return id == p.ID }); len(more) > 0 {
				fmt.Fprintf(&b, "  and %d more of the same institution, approved with it (-only for just this one): %s\n",
					len(more), strings.Join(more, ", "))
			}
		}
		if e.Status == ProposalPending && p.AtRunEnd {
			b.WriteString("  applied automatically when the enumeration ends (unless attribution is journal or off); " +
				"approve or reject it to decide it now\n")
		}
		b.WriteString(fitChoices(e))
		for _, s := range p.Signals {
			fmt.Fprintf(&b, "  - %s\n", s)
		}
		if o := e.Outcome; o != nil {
			switch o.Status {
			case ProposalApplied:
				moved := 0
				if o.Merge != nil {
					for _, m := range o.Merge.Edges {
						if m.Skipped == "" {
							moved++
						}
					}
				}
				fmt.Fprintf(&b, "  merged by %s at %s: %d relationships moved\n", o.Reviewer,
					o.At.Format(time.RFC3339), moved)
				if o.Merge != nil && len(o.Merge.FilledFields) > 0 {
					fmt.Fprintf(&b, "  filled %s from the duplicate\n", strings.Join(o.Merge.FilledFields, ", "))
				}
			case ProposalRetracted:
				fmt.Fprintf(&b, "  undone by %s at %s: restored as [%s]\n", o.Reviewer, o.At.Format(time.RFC3339),
					o.RestoredID)
				if len(o.KeptFields) > 0 {
					fmt.Fprintf(&b, "  %s [%s] keeps %s filled by the merge\n", p.Survivor, p.SurvivorID,
						strings.Join(o.KeptFields, ", "))
				}
			default:
				fmt.Fprintf(&b, "  %s by %s at %s\n", o.Status, o.Reviewer, o.At.Format(time.RFC3339))
				b.WriteString(o.text())
			}
		}
	}

	return b.String()
}
