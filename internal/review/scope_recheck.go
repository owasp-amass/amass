// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"context"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// Reevaluation for horizontal scope expansion, the counterpart of
// RecheckRelations. Every applied expansion records the witness edges the
// scored decision rested on; a re-check re-tests that witness as the Asset
// Database changes during (and after) an enumeration. When a witnessed
// relationship is gone the expansion no longer holds: one the engine added on
// its own is retracted (recorded with RecheckReviewer, so a later return of the
// evidence re-applies it), while one a person approved is reopened as a pending
// proposal for re-review rather than undone — a human decision stays sticky
// (ai-design-principles.md, principle 9). Nothing enumerated is deleted; only
// whether the domain stays in scope on the next run changes, and the change is
// surfaced for review.

// ScopeRecheckResult lists what a scope-expansion re-check changed.
type ScopeRecheckResult struct {
	Checked   int              `json:"checked"`
	Retracted []ScopeExpansion `json:"retracted,omitempty"`
	Flagged   []ScopeExpansion `json:"flagged,omitempty"`
}

// RecheckScopeExpansions re-tests every applied horizontal scope expansion
// against the witness it recorded. See the note above for what reopening means.
func RecheckScopeExpansions(ctx context.Context, g graph.Graph, j *Journal) (ScopeRecheckResult, error) {
	return recheckScopeExpansions(ctx, j, func(w []graph.WitnessEdge) (string, error) {
		return missingWitness(ctx, g, w)
	})
}

func recheckScopeExpansions(ctx context.Context, j *Journal, check witnessChecker) (ScopeRecheckResult, error) {
	var res ScopeRecheckResult

	applied, err := j.AppliedScopeExpansions()
	if err != nil {
		return res, err
	}
	sort.Slice(applied, func(a, b int) bool { return applied[a].ID < applied[b].ID })

	for _, e := range applied {
		if len(e.Witness) == 0 {
			continue
		}
		if err := ctx.Err(); err != nil {
			return res, err
		}
		res.Checked++

		missing, err := check(e.Witness)
		if err != nil {
			return res, err
		}
		if missing == "" {
			continue
		}

		if IsAIReviewer(e.Reviewer) {
			if err := j.RecordScopeExpansion(e.Retracted(RecheckReviewer)); err != nil {
				return res, err
			}
			res.Retracted = append(res.Retracted, e)
		} else {
			// A person approved it: reopen as a pending proposal for re-review
			// rather than undoing a human decision.
			if err := j.RecordScopeExpansion(ScopeExpansion{ID: e.ID, OrgID: e.OrgID, Org: e.Org,
				AssetType: e.AssetType, Asset: e.Asset, Confidence: e.Confidence, Signals: e.Signals,
				SignalIDs: e.SignalIDs, Witness: e.Witness, Ownership: e.Ownership, Gains: e.Gains,
				Status: ProposalPending}); err != nil {
				return res, err
			}
			res.Flagged = append(res.Flagged, e)
		}
	}

	return res, nil
}

// ScopeExpansionRedecidable reports whether a scope expansion can be re-applied
// automatically: it is still pending, or it was retracted by a re-check (not by
// a person). A person's rejection or retraction is sticky.
func ScopeExpansionRedecidable(status, reviewer string) bool {
	return status == ProposalPending ||
		(status == ProposalRetracted && reviewer == RecheckReviewer)
}

// BenchedSignalPrefix opens the signal that says why a domain is benched,
// among an expansion's signals.
const BenchedSignalPrefix = lens.BenchedSignalPrefix

// BenchedScope is an applied domain expansion a re-check found benched,
// with why (lens.BenchedDomain).
type BenchedScope struct {
	Expansion ScopeExpansion `json:"expansion"`
	Why       string         `json:"why"`
}

// RecheckBenchedExpansions re-reads the registration and page of every
// applied domain expansion: one whose registration has since expired or is
// held, whose page is now a parking or for-sale page, or that was
// registered again after it was admitted, is reopened as a pending
// proposal with why among its signals. That takes it out of scope on the
// next run until a person approves it again, whoever admitted it; one a
// person approved after it was found benched is not reopened again. A
// benched candidate is never admitted without a person (lens
// HorizontalExpansion), so a later pass does not put it back on its own.
func RecheckBenchedExpansions(ctx context.Context, g graph.Graph, j *Journal) ([]BenchedScope, error) {
	return recheckBenchedExpansions(ctx, j, func(domain string, admitted time.Time) (string, error) {
		return lens.BenchedDomain(ctx, g, domain, admitted)
	})
}

// benchedChecker says why an admitted domain is benched, or "".
type benchedChecker func(domain string, admitted time.Time) (string, error)

func recheckBenchedExpansions(ctx context.Context, j *Journal, benched benchedChecker) ([]BenchedScope, error) {
	applied, err := j.AppliedScopeExpansions()
	if err != nil {
		return nil, err
	}
	sort.Slice(applied, func(a, b int) bool { return applied[a].ID < applied[b].ID })

	var out []BenchedScope
	for _, e := range applied {
		if e.Kind() != DefaultScopeAssetType {
			continue
		}
		if !IsAIReviewer(e.Reviewer) && slices.ContainsFunc(e.Signals, func(s string) bool {
			return strings.HasPrefix(s, BenchedSignalPrefix)
		}) {
			// a person approved it knowing it was benched
			continue
		}
		if err := ctx.Err(); err != nil {
			return out, err
		}
		why, err := benched(e.Asset, e.At)
		if err != nil {
			return out, err
		}
		if why == "" {
			continue
		}

		reopened := ScopeExpansion{ID: e.ID, OrgID: e.OrgID, Org: e.Org, AssetType: e.AssetType, Asset: e.Asset,
			Confidence: e.Confidence, Signals: append(slices.Clone(e.Signals), BenchedSignalPrefix+why),
			SignalIDs: e.SignalIDs, Witness: e.Witness, Ownership: e.Ownership, Gains: e.Gains,
			Status: ProposalPending}
		if err := j.RecordScopeExpansion(reopened); err != nil {
			return out, err
		}
		out = append(out, BenchedScope{Expansion: e, Why: why})
	}

	return out, nil
}
