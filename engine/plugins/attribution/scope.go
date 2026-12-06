// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attribution

import (
	"context"
	"log/slog"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdb "github.com/owasp-amass/amass/v5/internal/db"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// What an automatic ownership brings under an in-scope organization is
// proposed to the session's scope, which decides by the rule it applies to
// every asset proposed to it (ownershipEvidence). The review journal keeps
// what became of each domain, netblock and autonomous system, as it does
// for the Horizontals plugin's candidates (review.ScopeExpansion): one the
// scope admitted is recorded as applied, so it is listed, can be retracted
// and is re-checked when its evidence changes, and one the scope left out
// is recorded as pending, for a person. A person's decision is honored: an
// asset they declined, or hold for their own review, is not proposed, and
// one they approved is admitted on that approval, here and at every later
// pass (admitApproved), because an ownership is written once and its
// assets are never proposed again. Assets of other types (an address, a
// registration or contact record, a certificate) share one record for the
// ownership (gains.go).

// declinedInReview and heldForReview say why an asset a person decided
// about was not proposed to the scope.
const (
	declinedInReview = "declined in review"
	heldForReview    = "held for review by a person"
)

// widenScope asks the session's scope to admit the assets an attribution
// brought under an in-scope organization, on the ownership's own evidence
// and score, and records what became of each (see above). An asset the
// scope does not admit stays out of scope with its ownership recorded.
func (t *tracker) widenScope(ctx context.Context, a review.AppliedOwnership) {
	ids := make([]string, 0, len(a.Gains))
	for _, g := range a.Gains {
		ids = append(ids, g.ID)
	}
	ents := amassdb.EntitiesByIds(ctx, t.sess.DB(), ids)
	evidence := ownershipEvidence(a)
	conf := review.ProposalConfidence(a.Proposal)
	approved, declined, held := support.PersonScopeDecisions(t.journal)
	restID := gainsID(a)
	var rest []review.ScopeGain

	for _, g := range a.Gains {
		ent := ents[g.ID]
		if ent == nil || ent.Asset == nil {
			continue
		}
		kept := support.ScopeExpansionType(g.Type)
		id := review.ScopeExpansionID(a.Proposal.OwnerID, g.Type, g.Key)
		if !kept {
			// the assets of other types are decided together
			id = restID
		}
		if declined[id] || held[id] {
			why := declinedInReview
			if !declined[id] {
				why = heldForReview
			}
			t.notWidened(a, g, "", "review", why)
			continue
		}

		ev := evidence
		approval, person := approved[id]
		if person {
			ev = append(append([]et.AdmissionEvidence(nil), evidence...), support.ReviewApproval(approval))
		}
		d, err := t.sess.Scope().Admit(&et.AdmissionRequest{Entity: ent, Via: t.p.name, Evidence: ev,
			Confidence: conf})
		if err != nil || d == nil {
			continue
		}

		switch d.Outcome {
		case et.Admitted:
			// one that matches the scope was in it already, and a
			// person's approval is its own record
			if kept && !person && d.DecidedBy != "matching" {
				t.recordGain(a, g, conf, review.ProposalApplied)
			}
		case et.Rejected:
			t.notWidened(a, g, string(d.Outcome), d.DecidedBy, d.Rationale)
			if kept {
				t.recordGain(a, g, conf, review.ProposalPending)
			} else if !person {
				rest = append(rest, review.ScopeGain{ID: g.ID, Type: g.Type, Asset: graph.AssetLabel(g)})
			}
		}
	}
	t.recordRest(a, rest, conf)
}

// notWidened logs that an asset an ownership brought was not admitted into
// scope, and why.
func (t *tracker) notWidened(a review.AppliedOwnership, g graph.Asset, outcome, by, why string) {
	t.sess.Log().Info("AI attribution's ownership did not widen the scope", "type", g.Type,
		"asset", graph.AssetLabel(g), "owner", a.Proposal.Owner, "outcome", outcome, "decided_by", by,
		"rationale", why, "proposal", a.Proposal.ID, slog.Group("plugin", "name", t.p.name))
}

// recordGain records in the review journal what became of a domain, a
// netblock or an autonomous system an ownership brought: applied, by the
// rule or by the model that decided the ownership, or pending for a
// person. The record carries the ownership's signals and stored evidence.
func (t *tracker) recordGain(a review.AppliedOwnership, g graph.Asset, conf int, status string) {
	if t.journal == nil {
		return
	}

	e := expansionOf(a, g.Type, g.Key, conf, status)
	if status == review.ProposalApplied {
		e.Reviewer = review.AutomaticReviewer
		if a.Proposal.ModelID != "" {
			e.Reviewer, e.DecidedConfidence = review.ClassifierReviewer(a.Proposal.ModelID), conf
		}
	}
	if err := t.journal.RecordScopeExpansion(e); err != nil {
		t.sess.Log().Warn("AI attribution could not record a scope expansion", "type", g.Type,
			"asset", graph.AssetLabel(g), "error", err.Error(), slog.Group("plugin", "name", t.p.name))
	}
}

// admitApproved admits the organization's scope expansions that a person
// approved in review and that are stored and not yet in scope. Nothing
// else brings such an approval to the scope for an asset an ownership
// brought: the ownership is written once, and a later pass or run finds it
// applied and proposes nothing.
func (t *tracker) admitApproved(ctx context.Context, org graph.Asset, approved map[string]review.ScopeExpansion) {
	for _, e := range approved {
		if e.OrgID != org.ID || ctx.Err() != nil {
			continue
		}
		if e.Kind() == review.ScopeGainsType {
			t.admitGains(ctx, e)
			continue
		}
		ent := support.ScopeExpansionEntity(ctx, t.sess, e.Kind(), e.Asset)
		if ent == nil || ent.Asset == nil || t.inScope(ent) {
			continue
		}

		d, err := t.sess.Scope().Admit(&et.AdmissionRequest{Entity: ent, Via: t.p.name,
			Evidence: []et.AdmissionEvidence{support.ReviewApproval(e)}, Confidence: e.Confidence})
		if err != nil || d == nil || d.Outcome != et.Admitted {
			continue
		}
		t.sess.Log().Info("AI attribution admitted an asset approved in review", "type", e.Kind(),
			"asset", e.Asset, "owner", e.Org, "decided_by", e.Reviewer, "proposal", e.ID,
			slog.Group("plugin", "name", t.p.name))
	}
}
