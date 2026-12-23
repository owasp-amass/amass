// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// DeclinedScopeExpansions returns the IDs of the expansions a person turned
// down (their latest record is a rejection or a retraction by a reviewer who
// is not amass-ai), so no later enumeration widens its scope to them again.
// One the reevaluation sweep retracted is not among them: the evidence may
// return.
func (j *Journal) DeclinedScopeExpansions() (map[string]bool, error) {
	all, err := j.ScopeExpansions()
	if err != nil {
		return nil, err
	}

	out := map[string]bool{}
	for _, e := range all {
		if (e.Status == ProposalRetracted || e.Status == ProposalRejected) && !IsAIReviewer(e.Reviewer) {
			out[e.ID] = true
		}
	}
	return out, nil
}

// ModelRejectedScopeExpansions returns the expansions a model or classifier
// rejected on its own (their latest record is a rejection by an amass-ai
// reviewer), by ID. A later pass keeps such a rejection, rather than
// leaving the candidate for review again, unless the candidate has gained a
// signal since (ScopeExpansion.Covers); a person can still approve it.
func (j *Journal) ModelRejectedScopeExpansions() (map[string]ScopeExpansion, error) {
	all, err := j.ScopeExpansions()
	if err != nil {
		return nil, err
	}

	out := map[string]ScopeExpansion{}
	for _, e := range all {
		if e.Status == ProposalRejected && IsAIReviewer(e.Reviewer) {
			out[e.ID] = e
		}
	}
	return out, nil
}

// Covers reports whether the expansion was decided on every one of the
// signals given: a candidate found again on no new signal is the one that
// was decided.
func (e ScopeExpansion) Covers(signalIDs []string) bool {
	for _, s := range signalIDs {
		if !slices.Contains(e.SignalIDs, s) {
			return false
		}
	}
	return true
}

// HeldScopeExpansions returns the expansions a person put back for review
// by retracting the main model's automatic rejection, by ID, so no model or
// classifier decides them again before the person does.
func (j *Journal) HeldScopeExpansions() (map[string]bool, error) {
	all, err := j.ScopeExpansions()
	if err != nil {
		return nil, err
	}

	out := map[string]bool{}
	for _, e := range all {
		if e.Status == ProposalPending && e.Reviewer != "" && !IsAIReviewer(e.Reviewer) {
			out[e.ID] = true
		}
	}
	return out, nil
}

// ApprovedScopeExpansions returns the expansions whose latest record is a
// person's approval, by ID, so a later enumeration that finds the candidate
// again admits it on that approval.
func (j *Journal) ApprovedScopeExpansions() (map[string]ScopeExpansion, error) {
	all, err := j.ScopeExpansions()
	if err != nil {
		return nil, err
	}

	out := map[string]ScopeExpansion{}
	for _, e := range all {
		if e.Status == ProposalApplied && e.Reviewer != "" && !IsAIReviewer(e.Reviewer) {
			out[e.ID] = e
		}
	}
	return out, nil
}

// AutomaticScopeExpansions returns the expansions whose latest record is
// one the expansion rule itself applied (AutomaticReviewer), by ID. A later
// enumeration keeps such an asset in scope although the rule would not
// admit it now: a decision already made stands when the rule changes,
// until its evidence is gone (the re-check retracts it) or a person decides
// otherwise.
func (j *Journal) AutomaticScopeExpansions() (map[string]ScopeExpansion, error) {
	all, err := j.ScopeExpansions()
	if err != nil {
		return nil, err
	}

	out := map[string]ScopeExpansion{}
	for _, e := range all {
		if e.Status == ProposalApplied && e.Reviewer == AutomaticReviewer {
			out[e.ID] = e
		}
	}
	return out, nil
}

// PendingScopeExpansions returns the expansions waiting for a person.
func (j *Journal) PendingScopeExpansions() ([]ScopeExpansion, error) {
	all, err := j.ScopeExpansions()
	if err != nil {
		return nil, err
	}

	var out []ScopeExpansion
	for _, e := range all {
		if e.Status == ProposalPending {
			out = append(out, e)
		}
	}
	return out, nil
}

// DecideScopeExpansion records a person's decision on a pending expansion,
// or on one the main model rejected on its own: ProposalApplied approves it
// (the next enumeration that finds the candidate admits it),
// ProposalRejected turns it down for good.
func DecideScopeExpansion(j *Journal, id, status, reviewer string) (ScopeExpansion, error) {
	if status != ProposalApplied && status != ProposalRejected {
		return ScopeExpansion{}, fmt.Errorf("a scope expansion is approved or rejected, not %q", status)
	}
	if reviewer == "" || IsAIReviewer(reviewer) {
		return ScopeExpansion{}, errors.New("a person's name is required as the reviewer")
	}

	all, err := j.ScopeExpansions()
	if err != nil {
		return ScopeExpansion{}, err
	}
	for _, e := range all {
		if e.ID != id {
			continue
		}
		if !PersonDecidable(e.Status, e.Reviewer) {
			return ScopeExpansion{}, fmt.Errorf("scope expansion %s is %s, not pending", id, e.Status)
		}

		// a zero time is filled with now when recorded
		e.Status, e.Reviewer, e.At = status, reviewer, time.Time{}
		if err := j.RecordScopeExpansion(e); err != nil {
			return ScopeExpansion{}, err
		}
		return e, nil
	}
	return ScopeExpansion{}, fmt.Errorf("no scope expansion %s in the journal", id)
}

// noteElsewhere tells each pending expansion how the same asset was decided
// for other organizations. Each organization is decided on its own evidence,
// so one may be rejected and the other still wait; whoever reviews it should
// know of the decision already made.
func noteElsewhere(all []ScopeExpansion) {
	key := func(e ScopeExpansion) string { return e.Kind() + "\x00" + strings.ToLower(e.Asset) }
	decided := map[string][]int{}
	for i, e := range all {
		if e.Kind() != ScopeGainsType && (e.Status == ProposalApplied || e.Status == ProposalRejected) {
			decided[key(e)] = append(decided[key(e)], i)
		}
	}
	for i, e := range all {
		if e.Status != ProposalPending || e.Kind() == ScopeGainsType {
			continue
		}
		for _, o := range decided[key(e)] {
			d := all[o]
			if d.OrgID == e.OrgID {
				continue
			}
			note := d.Status + " for " + d.Org
			if d.Reviewer != "" {
				note += " by " + d.Reviewer
			}
			if d.Advice != nil && d.Advice.Reason != "" && IsAIReviewer(d.Reviewer) {
				note += ": " + d.Advice.Reason
			}
			all[i].Elsewhere = append(all[i].Elsewhere, note)
		}
	}
}

// FormatScopeExpansions renders scope expansions for review.
func FormatScopeExpansions(entries []ScopeExpansion) string {
	if len(entries) == 0 {
		return "No scope expansions in the journal.\n"
	}

	var b strings.Builder
	for i, e := range entries {
		if i > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "%s  %s\n", e.ID, strings.ToUpper(e.Status))
		if e.Kind() == ScopeGainsType {
			names := make([]string, 0, len(e.Gains))
			for _, g := range e.Gains {
				names = append(names, g.Type+" "+g.Asset)
			}
			fmt.Fprintf(&b, "  widen %s's scope to the %d other asset(s) an ownership brought (confidence %d): %s\n",
				e.Org, len(e.Gains), e.Confidence, strings.Join(names, ", "))
		} else {
			fmt.Fprintf(&b, "  widen %s's scope to %s %s (confidence %d)\n", e.Org, e.Kind(), e.Asset, e.Confidence)
		}
		if len(e.Signals) > 0 {
			fmt.Fprintf(&b, "  evidence: %s\n", strings.Join(e.Signals, "; "))
		}
		if e.Ownership != "" {
			fmt.Fprintf(&b, "  brought by ownership %s, whose evidence this is\n", e.Ownership)
		}
		if a := e.Advice; a != nil && (e.Status == ProposalPending || IsAIReviewer(e.Reviewer)) {
			fmt.Fprintf(&b, "  advice: %s would %s (confidence %d)", a.Model, a.Decision, a.Confidence)
			if a.Reason != "" {
				fmt.Fprintf(&b, ": %s", a.Reason)
			}
			b.WriteString("\n")
		}
		for _, d := range e.Elsewhere {
			fmt.Fprintf(&b, "  the same asset was %s\n", d)
		}
		if e.Reviewer != "" {
			fmt.Fprintf(&b, "  by %s\n", e.Reviewer)
		}
	}
	return b.String()
}
