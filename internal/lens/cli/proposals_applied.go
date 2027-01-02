// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/review"
)

// AIDecisionCounts counts, by kind, decisions the AI made on its own (a
// reviewer beginning "amass-ai").
type AIDecisionCounts struct {
	Ownership       int `json:"ownership"`
	Merges          int `json:"merges"`
	Identities      int `json:"identities"`
	NameKinds       int `json:"name_kinds"`
	Accounts        int `json:"accounts"`
	ScopeExpansions int `json:"scope_expansions"`
	DocumentLeads   int `json:"document_leads"`
	Total           int `json:"total"`
}

// AppliedSummary counts, by kind, the graph changes the AI applied
// automatically, and in Rejected the proposals it rejected automatically,
// so what it did without a human in the loop can be surfaced and undone.
// It is the counterpart of PendingSummary.
type AppliedSummary struct {
	AIDecisionCounts
	Rejected *AIDecisionCounts `json:"rejected,omitempty"`
}

// Empty reports whether the AI decided nothing on its own.
func (s AppliedSummary) Empty() bool { return s.Total == 0 && s.Rejected == nil }

// AppliedByAISummary counts the decisions the AI made on its own, by kind,
// whose latest outcome is applied, or rejected, by an automatic reviewer.
// keep, when set, chooses by the time a decision was made which are counted,
// so a caller can report just the current run. Decisions whose entities
// exists says are gone are not counted, as the listing leaves them out; nil
// counts them all. It reads the same journal that "amass review" reads.
func AppliedByAISummary(j *review.Journal, keep func(time.Time) bool, exists EntityExists) (AppliedSummary, error) {
	var s AppliedSummary
	if j == nil {
		return s, errors.New("-journal required")
	}

	var rejected AIDecisionCounts
	for _, k := range proposalKinds {
		if k.applied[0] == "" && k.rejected[0] == "" {
			continue
		}
		recs, err := k.read(j)
		if err != nil {
			return s, err
		}
		for _, r := range recs.records() {
			switch {
			case keep != nil && !keep(r.decided):
			case k.applied[0] != "" && r.decidedByAI(review.ProposalApplied):
				if live(exists, r.entities...) {
					s.add(k.key)
				}
			case k.rejected[0] != "" && r.decidedByAI(review.ProposalRejected):
				if live(exists, r.entities...) {
					rejected.add(k.key)
				}
			}
		}
	}
	if rejected.Total > 0 {
		s.Rejected = &rejected
	}
	return s, nil
}

// add counts one decision of the kind key.
func (c *AIDecisionCounts) add(key string) {
	*c.counter(key)++
	c.Total++
}

// counter is the count for a kind's key.
func (c *AIDecisionCounts) counter(key string) *int {
	switch key {
	case "ownership":
		return &c.Ownership
	case "merges":
		return &c.Merges
	case "identities":
		return &c.Identities
	case "name_kinds":
		return &c.NameKinds
	case "accounts":
		return &c.Accounts
	case "scope_expansions":
		return &c.ScopeExpansions
	case "document_leads":
		return &c.DocumentLeads
	}
	panic("no AI decision count for " + key)
}

// phrase names c's counts by kind, with the nouns nouns picks for a kind.
func (c *AIDecisionCounts) phrase(nouns func(proposalKind) [2]string) string {
	var parts []string
	for _, k := range proposalKinds {
		if n := nouns(k); n[0] != "" {
			if part := kindSummary(*c.counter(k.key), n); part != "" {
				parts = append(parts, part)
			}
		}
	}
	return strings.Join(parts, ", ")
}

// Line renders the summary as one sentence naming the counts by kind and
// pointing at the review command, or "" when the AI decided nothing (so a
// caller prints it only when there is something to say).
func (s AppliedSummary) Line() string {
	var parts []string
	if s.Total > 0 {
		parts = append(parts, fmt.Sprintf("%d change(s) the AI made automatically: %s", s.Total,
			s.phrase(func(k proposalKind) [2]string { return k.applied })))
	}
	if r := s.Rejected; r != nil {
		parts = append(parts, fmt.Sprintf("%d proposal(s) it rejected automatically: %s", r.Total,
			r.phrase(func(k proposalKind) [2]string { return k.rejected })))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "; ") + " — review with 'amass review applied'"
}

// listApplied reports the decisions the AI made on its own (amass review
// applied): the counts by kind, then each decision with its ID and the same
// detail the proposal listings show, so it can be undone.
func listApplied(j *review.Journal, format string, out io.Writer) error {
	if j == nil {
		return errors.New("-journal required")
	}

	s, err := AppliedByAISummary(j, nil, nil)
	if err != nil {
		return err
	}
	if format == "json" {
		return writeJSON(out, s)
	}

	line := s.Line()
	if line == "" {
		_, err = fmt.Fprintln(out, "The AI has decided nothing by itself.")
		return err
	}
	text, err := AppliedProposalsText(j)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%s\n\n%s", line, text)
	return err
}

// AppliedProposalsText lists, for the MCP list, each change the AI applied
// to the graph, and each proposal it rejected, on its own, with the same
// detail "amass review" shows — the counterpart of PendingProposalsText.
// (enumeration_status gives the counts; this gives the items.)
func AppliedProposalsText(j *review.Journal) (string, error) {
	return AppliedProposalsTextLive(j, nil, ProposalPage{})
}

// AppliedProposalsTextLive is AppliedProposalsText, leaving out the
// decisions whose entities exists says are gone, and showing the page asked
// for.
func AppliedProposalsTextLive(j *review.Journal, exists EntityExists, page ProposalPage) (string, error) {
	items, err := DecisionItems(j)
	if err != nil {
		return "", err
	}

	items = slices.DeleteFunc(items, func(d DecisionItem) bool {
		return (d.Status != DecisionApplied && d.Status != DecisionRejected) || !page.keeps(d.At) ||
			!live(exists, d.EntityIDs...)
	})
	if len(items) == 0 {
		return "The AI has decided nothing by itself" + page.scope() + ".", nil
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%d decision(s)%s the AI made automatically; retract an applied one, or approve or "+
		"retract a rejected one, to undo it:\n", len(items), page.scope())
	start, end := page.span(len(items))
	for _, d := range items[start:end] {
		fmt.Fprintf(&b, "\n%s %s (%s by %s)\n%s\n", d.Kind, d.ID, d.Status, d.Reviewer, d.Summary)
		if o := page.origin(d.At); o != "" {
			fmt.Fprintf(&b, "decided during: %s\n", o)
		}
	}
	if rest := page.rest(len(items)); rest != "" {
		b.WriteString("\n" + rest + "\n")
	}
	return b.String(), nil
}
