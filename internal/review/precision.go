// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"fmt"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/lens"
)

// MinDecidedForPrecision is the number of decisions by a person a signal
// needs before its precision says much; below it the report flags the signal.
const MinDecidedForPrecision = 5

// SignalPrecision is how people have judged the decisions one catalog
// signal stood behind.
type SignalPrecision struct {
	Signal string `json:"signal"`
	// Weight is the signal's weight in its catalog, to hold against
	// Precision: a high weight on a signal people often reject is one to
	// lower. It is 0 for a signal the catalog no longer has.
	Weight float64 `json:"weight"`
	// Applied and Rejected count the decisions of a person.
	Applied  int `json:"applied"`
	Rejected int `json:"rejected"`
	// Automatic counts what a rule or a model decided and no person has
	// reviewed since.
	Automatic int     `json:"automatic"`
	Retracted int     `json:"retracted"`
	Pending   int     `json:"pending"`
	Precision float64 `json:"precision"`
	// Thin is true when a person decided fewer than MinDecidedForPrecision
	// of them, so Precision is not yet a measure.
	Thin bool `json:"thin"`
}

// Decided is the number of decisions a person made.
func (s SignalPrecision) Decided() int { return s.Applied + s.Rejected }

// PrecisionReport is the precision of the signals behind each kind of
// journaled decision: who owns an asset, which domains, netblocks and
// autonomous systems join a scope, and which assets join it because an
// ownership brought them.
type PrecisionReport struct {
	Ownership      []SignalPrecision `json:"ownership"`
	RelatedDomain  []SignalPrecision `json:"related_domain"`
	Infrastructure []SignalPrecision `json:"infrastructure"`
	// OwnershipScope judges the ownership signals by the scope expansions
	// an ownership brought: whether its evidence was enough to widen the
	// scope, which is another question than who owns the asset.
	OwnershipScope []SignalPrecision `json:"ownership_scope"`
	// LeftOut counts the scope expansions in none of the lists: the record
	// names no signal, or one that no catalog it could belong to has.
	LeftOut int `json:"scope_expansions_left_out"`
}

// decision is one journaled decision as the report reads it: the signals
// behind it, its latest status, and who gave it that status.
type decision struct {
	signals  []string
	status   string
	reviewer string
}

// count adds a decision to the signal's counts. Only a person's decision
// says whether the signal was right: an approval is applied, and a
// rejection, or the retraction of what a rule or a model had applied, is
// rejected. What a rule or a model decided and nobody has reviewed is
// automatic, and what a re-check or a merge took back is retracted;
// neither says anything about the signal, and a rule that admits on a
// signal would otherwise vouch for it.
func (s *SignalPrecision) count(d decision) {
	person := d.reviewer != "" && !IsAIReviewer(d.reviewer)
	switch {
	case d.status == ProposalPending:
		s.Pending++
	case d.status == ProposalApplied && person:
		s.Applied++
	case (d.status == ProposalRejected || d.status == ProposalRetracted) && person:
		s.Rejected++
	case d.status == ProposalApplied || d.status == ProposalRejected:
		s.Automatic++
	case d.status == ProposalRetracted:
		s.Retracted++
	}
}

// signalPrecisions counts the decisions each signal stood behind. Precision
// is applied / (applied + rejected), over a person's decisions. Signals are
// ordered by precision, lowest first, so the ones to tune come first; thin
// signals follow. lookup gives a signal's catalog entry, for its weight.
func signalPrecisions(decisions []decision, lookup func(string) (lens.OwnershipSignal, bool)) []SignalPrecision {
	by := map[string]*SignalPrecision{}
	for _, d := range decisions {
		seen := map[string]bool{}
		for _, id := range d.signals {
			if seen[id] {
				continue
			}
			seen[id] = true

			s, ok := by[id]
			if !ok {
				s = &SignalPrecision{Signal: id}
				if def, known := lookup(id); known {
					s.Weight = def.Weight
				}
				by[id] = s
			}
			s.count(d)
		}
	}

	out := make([]SignalPrecision, 0, len(by))
	for _, s := range by {
		if d := s.Decided(); d > 0 {
			s.Precision = float64(s.Applied) / float64(d)
		}
		s.Thin = s.Decided() < MinDecidedForPrecision
		out = append(out, *s)
	}

	sort.Slice(out, func(a, b int) bool {
		if out[a].Thin != out[b].Thin {
			return !out[a].Thin
		}
		if out[a].Precision != out[b].Precision {
			return out[a].Precision < out[b].Precision
		}
		return out[a].Signal < out[b].Signal
	})
	return out
}

// SignalPrecisions is how people judged the ownership proposals each
// ownership signal stood behind.
func SignalPrecisions(entries []OwnershipEntry) []SignalPrecision {
	decisions := make([]decision, 0, len(entries))
	for _, e := range entries {
		d := decision{signals: e.Proposal.SignalIDs, status: e.Status}
		if e.Outcome != nil {
			d.reviewer = e.Outcome.Reviewer
		}
		decisions = append(decisions, d)
	}
	return signalPrecisions(decisions, lens.LookupOwnershipSignal)
}

// ScopeSignalPrecisions is how people judged the scope expansions each
// signal stood behind, in the report's three lists of them: the
// related-domain signals behind domains, the infrastructure signals behind
// netblocks and autonomous systems, and the ownership signals behind what
// an ownership brought (ScopeExpansion.Ownership; a record written before
// that was kept is told by its signals, all of them ownership signals and
// not all its own catalog's). An expansion whose signals none of these
// catalogs has, or that names none, is counted in LeftOut.
func ScopeSignalPrecisions(all []ScopeExpansion) PrecisionReport {
	var dom, infra, brought []decision
	var r PrecisionReport
	for _, e := range all {
		d := decision{signals: e.SignalIDs, status: e.Status, reviewer: e.Reviewer}
		domain := e.Kind() == DefaultScopeAssetType
		switch {
		case e.Ownership != "" && len(d.signals) > 0:
			brought = append(brought, d)
		case domain && catalogHas(d.signals, lens.LookupHorizontalSignal):
			dom = append(dom, d)
		case !domain && catalogHas(d.signals, lens.LookupInfrastructureSignal):
			infra = append(infra, d)
		case catalogHas(d.signals, lens.LookupOwnershipSignal):
			brought = append(brought, d)
		default:
			r.LeftOut++
		}
	}

	r.RelatedDomain = signalPrecisions(dom, lens.LookupHorizontalSignal)
	r.Infrastructure = signalPrecisions(infra, lens.LookupInfrastructureSignal)
	r.OwnershipScope = signalPrecisions(brought, lens.LookupOwnershipSignal)
	return r
}

// catalogHas reports whether ids names at least one signal and lookup knows
// every one of them.
func catalogHas(ids []string, lookup func(string) (lens.OwnershipSignal, bool)) bool {
	for _, id := range ids {
		if _, ok := lookup(id); !ok {
			return false
		}
	}
	return len(ids) > 0
}

// SignalPrecisionReport reads the journal's ownership proposals and scope
// expansions into the report.
func SignalPrecisionReport(j *Journal) (PrecisionReport, error) {
	entries, err := j.OwnershipEntries()
	if err != nil {
		return PrecisionReport{}, err
	}
	expansions, err := j.ScopeExpansions()
	if err != nil {
		return PrecisionReport{}, err
	}

	r := ScopeSignalPrecisions(expansions)
	r.Ownership = SignalPrecisions(entries)
	return r, nil
}

// FormatSignalPrecisions renders one list of the report, or says that the
// journal holds nothing of the kind (what names it: "ownership proposals").
func FormatSignalPrecisions(rows []SignalPrecision, what string) string {
	if len(rows) == 0 {
		return "No " + what + " in the journal name a signal."
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%-34s %6s %9s %7s %8s %9s %9s %7s\n", "signal", "weight", "precision", "applied", "rejected",
		"automatic", "retracted", "pending")
	for _, s := range rows {
		precision := fmt.Sprintf("%.2f", s.Precision)
		if s.Decided() == 0 {
			precision = "-"
		}
		if s.Thin {
			precision += "*"
		}

		fmt.Fprintf(&b, "%-34s %6.2f %9s %7d %8d %9d %9d %7d\n", s.Signal, s.Weight, precision, s.Applied, s.Rejected,
			s.Automatic, s.Retracted, s.Pending)
	}
	return strings.TrimRight(b.String(), "\n")
}

// FormatPrecisionReport renders the report for amass review
// signal-precision: a list for each kind of decision, then how to read
// them.
func FormatPrecisionReport(r PrecisionReport) string {
	var b strings.Builder
	for _, part := range []struct {
		title, what string
		rows        []SignalPrecision
	}{
		{"Ownership signals", "ownership proposals", r.Ownership},
		{"Related-domain signals", "scope expansions to a domain", r.RelatedDomain},
		{"Infrastructure signals", "scope expansions to a netblock or an autonomous system", r.Infrastructure},
		{"Ownership signals behind scope expansions", "scope expansions an ownership brought", r.OwnershipScope},
	} {
		fmt.Fprintf(&b, "%s\n%s\n\n", part.title, FormatSignalPrecisions(part.rows, part.what))
	}

	b.WriteString("precision = applied / (applied + rejected), counting a person's decisions only\n")
	b.WriteString("rejected includes what a rule or a model applied and a person retracted\n")
	b.WriteString("automatic = decided by a rule or a model and not reviewed by a person\n")
	fmt.Fprintf(&b, "* fewer than %d decisions by a person", MinDecidedForPrecision)
	if r.LeftOut > 0 {
		fmt.Fprintf(&b, "\n%d scope expansion(s) left out: the record names no signal, or one its catalog does not "+
			"have", r.LeftOut)
	}
	return b.String()
}
