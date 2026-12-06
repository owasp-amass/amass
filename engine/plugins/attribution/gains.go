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
	dbt "github.com/owasp-amass/asset-db/types"
)

// An ownership brings more than domains, netblocks and autonomous systems:
// addresses, registration and contact records, certificates. Whether its
// evidence is enough to put them in scope is one question, so the ones the
// scope leaves out share one review record for the ownership
// (review.ScopeGainsType): a pending scope expansion that lists them. A
// person who approves it has them admitted at the next attribution pass
// (admitGains); one who rejects it keeps them out. When they all came into
// scope another way meanwhile, an address inside a netblock that was
// admitted since, nothing is left to decide and the record is retracted
// (settleGains).

// gainsID is the ID of the ownership's record for its other assets.
func gainsID(a review.AppliedOwnership) string {
	return review.ScopeExpansionID(a.Proposal.OwnerID, review.ScopeGainsType, a.Proposal.ID)
}

// expansionOf is the scope expansion of something an ownership brought,
// with the ownership's signals and stored evidence, and its ID.
func expansionOf(a review.AppliedOwnership, assetType, asset string, conf int, status string) review.ScopeExpansion {
	return review.ScopeExpansion{OrgID: a.Proposal.OwnerID, Org: a.Proposal.Owner, AssetType: assetType, Asset: asset,
		Confidence: conf, Signals: a.Proposal.Signals, SignalIDs: a.Proposal.SignalIDs, Witness: a.Proposal.Witness,
		Ownership: a.Proposal.ID, Status: status}
}

// recordRest records the other assets an ownership brought that the scope
// left out, as one pending scope expansion for a person.
func (t *tracker) recordRest(a review.AppliedOwnership, rest []review.ScopeGain, conf int) {
	if t.journal == nil || len(rest) == 0 {
		return
	}

	e := expansionOf(a, review.ScopeGainsType, a.Proposal.ID, conf, review.ProposalPending)
	e.Gains = rest
	if err := t.journal.RecordScopeExpansion(e); err != nil {
		t.sess.Log().Warn("AI attribution could not record a scope expansion", "type", e.AssetType,
			"asset", e.Asset, "error", err.Error(), slog.Group("plugin", "name", t.p.name))
		return
	}
	t.sess.Log().Info("AI attribution left an ownership's other assets for review", "owner", a.Proposal.Owner,
		"assets", len(rest), "proposal", a.Proposal.ID, "record", gainsID(a), slog.Group("plugin", "name", t.p.name))
}

// inScope reports whether the stored asset is in the session's scope.
func (t *tracker) inScope(ent *dbt.Entity) bool {
	match, conf := t.sess.Scope().IsAssetInScope(ent.Asset, 0)
	return match != nil && conf > 0
}

// outOfScope returns the record's assets that are stored and not in scope.
func (t *tracker) outOfScope(ctx context.Context, e review.ScopeExpansion) []*dbt.Entity {
	ids := make([]string, 0, len(e.Gains))
	for _, g := range e.Gains {
		ids = append(ids, g.ID)
	}

	ents := amassdb.EntitiesByIds(ctx, t.sess.DB(), ids)
	out := make([]*dbt.Entity, 0, len(ents))
	for _, id := range ids {
		if ent := ents[id]; ent != nil && ent.Asset != nil && !t.inScope(ent) {
			out = append(out, ent)
		}
	}
	return out
}

// admitGains admits the assets of an ownership's record that a person
// approved in review.
func (t *tracker) admitGains(ctx context.Context, e review.ScopeExpansion) {
	for _, ent := range t.outOfScope(ctx, e) {
		d, err := t.sess.Scope().Admit(&et.AdmissionRequest{Entity: ent, Via: t.p.name,
			Evidence: []et.AdmissionEvidence{support.ReviewApproval(e)}, Confidence: e.Confidence})
		if err != nil || d == nil || d.Outcome != et.Admitted {
			continue
		}
		t.sess.Log().Info("AI attribution admitted an asset approved in review", "type", string(ent.Asset.AssetType()),
			"asset", ent.Asset.Key(), "owner", e.Org, "decided_by", e.Reviewer, "proposal", e.ID,
			slog.Group("plugin", "name", t.p.name))
	}
}

// pendingGains are the records for ownerships' other assets that wait for
// a person, read once for a pass.
func (t *tracker) pendingGains() []review.ScopeExpansion {
	if t.journal == nil {
		return nil
	}

	all, _ := t.journal.PendingScopeExpansions()
	var out []review.ScopeExpansion
	for _, e := range all {
		if e.Kind() == review.ScopeGainsType {
			out = append(out, e)
		}
	}
	return out
}

// settleGains retracts the organization's pending records whose assets are
// all in scope now: nothing is left for a person to decide. The re-check's
// name is on the retraction, as on every one that no person made.
func (t *tracker) settleGains(ctx context.Context, org graph.Asset, pending []review.ScopeExpansion) {
	for _, e := range pending {
		if e.OrgID != org.ID || ctx.Err() != nil || len(t.outOfScope(ctx, e)) > 0 {
			continue
		}
		if err := t.journal.RecordScopeExpansion(e.Retracted(review.RecheckReviewer)); err != nil {
			continue
		}
		t.sess.Log().Info("AI attribution settled an ownership's other assets: all are in scope", "owner", e.Org,
			"assets", len(e.Gains), "record", e.ID, slog.Group("plugin", "name", t.p.name))
	}
}
