// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/amass/v6/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v6/internal/lens"
	"github.com/owasp-amass/amass/v6/internal/review"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// expandRelatedInfrastructure is the scored replacement for the single-signal
// netblock/AS expansion the handlers used to do. For an in-scope organization it
// scores the netblocks and autonomous systems the infrastructure signals tie to
// it (internal/lens: RIR netblock/AS registrant, and prefixes the org's AS
// announces, with privacy-proxy registrants excluded), adds the strongly-
// supported ones to scope, and records every decision in the review journal so
// it is auditable and reconsiderable by the same reevaluation sweep. Announced-
// only (corroboration) candidates are left as pending proposals. Scope is never
// grown when the expansion policy admits nothing. It runs again as the domain
// pass does, paced apart from it.
func (h *horizPlugin) expandRelatedInfrastructure(e *et.Event, orgEnt *dbt.Entity) {
	sess := e.Session
	if !h.expands(sess, orgEnt, oam.Netblock) {
		return
	}
	h.evaluate(sess, orgEnt, passInfrastructure, func(ev *evaluation) { h.scoreRelatedInfrastructure(sess, orgEnt, ev) })
}

// scoreRelatedInfrastructure is one run of the netblock and autonomous
// system pass for the organization.
func (h *horizPlugin) scoreRelatedInfrastructure(sess et.Session, orgEnt *dbt.Entity, ev *evaluation) {
	ctx, cancel := context.WithTimeout(sess.Ctx(), time.Minute)
	defer cancel()

	adapter := oamrepo.New(sess.DB(), sess.Config())
	report, err := lens.FindRelatedInfrastructureVouched(ctx, adapter, orgEnt.ID, h.speaksFor(sess, orgEnt))
	if err != nil {
		sess.Log().Error("related infrastructure could not be read", "error", err,
			slog.Group("plugin", "name", h.name))
		return
	}

	expand, needsReview := lens.InfrastructureExpansion(report)
	c := countsOf(len(expand), len(needsReview))
	notAdded := func(a lens.InfrastructureAsset, reason string) {
		h.say(sess, ev, a.AssetType+" "+a.Asset, "infrastructure correlation did not add a candidate", reason,
			"type", a.AssetType, "asset", a.Asset, "org", report.Org, "confidence", a.Confidence)
	}
	j := h.journalFor(sess)
	approved, declined, _ := support.PersonScopeDecisions(j)
	rejected := support.ModelRejections(j)
	applied := map[string]bool{}
	if j != nil {
		if all, err := j.AppliedScopeExpansions(); err == nil {
			for _, e := range all {
				applied[e.ID] = true
			}
		}
	}
	for _, a := range expand {
		id := review.ScopeExpansionID(orgEnt.ID, a.AssetType, a.Asset)
		if declined[id] {
			notAdded(a, declinedInReview)
			continue
		}
		if _, personApproved := approved[id]; !personApproved && !applied[id] {
			// the rule would admit it: a model, when the session has one,
			// confirms it first, as it does a domain
			switch added, why := h.admitInfraChecked(ctx, sess, j, orgEnt, report.Org, a, ev); {
			case added:
				c.added++
			case why == "":
				c.inScope++
			case why != forPerson:
				notAdded(a, why)
			}
			continue
		}
		added, why := h.widenScopeToAsset(ctx, sess, a.AssetType, a.Asset, a.Confidence,
			signalEvidence(a.SignalIDs, et.StrengthStrong, a.ContributedSignals...)...)
		if !added {
			if why == "" {
				c.inScope++
			} else {
				notAdded(a, why)
			}
			continue
		}
		c.added++
		sess.Log().Info("infrastructure correlation widened scope",
			"type", a.AssetType, "asset", a.Asset, "org", report.Org, "confidence", a.Confidence,
			"signals", strings.Join(a.SignalIDs, ","), slog.Group("plugin", "name", h.name))
		if _, ok := approved[id]; !ok {
			h.recordInfraExpansion(j, orgEnt.ID, report.Org, a, review.ProposalApplied, review.AutomaticReviewer, 0, nil)
		}
	}
	for _, a := range needsReview {
		id := review.ScopeExpansionID(orgEnt.ID, a.AssetType, a.Asset)
		if declined[id] {
			notAdded(a, declinedInReview)
			continue
		}
		if r, ok := rejected[id]; ok && r.Covers(a.SignalIDs) {
			notAdded(a, rejectedByModel(r))
			continue
		}
		// what is in scope stays there, as a domain does, and is not
		// proposed for it
		if ent := support.ScopeExpansionEntity(ctx, sess, a.AssetType, a.Asset); ent != nil &&
			standsInScope(sess, ent) {
			c.review--
			c.inScope++
			continue
		}
		if e, ok := approved[id]; ok {
			if added, _ := h.widenScopeToAsset(ctx, sess, a.AssetType, a.Asset, a.Confidence,
				append(signalEvidence(a.SignalIDs, et.StrengthSupporting), support.ReviewApproval(e))...); added {
				sess.Log().Info("infrastructure correlation widened scope", "type", a.AssetType, "asset", a.Asset,
					"org", report.Org, "decided_by", e.Reviewer, slog.Group("plugin", "name", h.name))
			}
			continue
		}
		h.recordInfraExpansion(j, orgEnt.ID, report.Org, a, review.ProposalPending, "", 0, nil)
		h.say(sess, ev, a.AssetType+" "+a.Asset, "infrastructure correlation left a candidate for review", "",
			"type", a.AssetType, "asset", a.Asset, "org", report.Org, "confidence", a.Confidence,
			"signals", strings.Join(a.SignalIDs, ","), "recorded", j != nil)
	}

	h.summarize(sess, ev, "infrastructure correlation evaluated", report.Org, c)
}

func (h *horizPlugin) recordInfraExpansion(j *review.Journal, orgID, org string, a lens.InfrastructureAsset,
	status, reviewer string, decided int, advice *review.ScopeAdvice) {
	if j == nil {
		return
	}
	_ = j.RecordScopeExpansion(review.ScopeExpansion{
		OrgID: orgID, Org: org, AssetType: a.AssetType, Asset: a.Asset,
		Confidence: a.Confidence, Signals: a.Signals, SignalIDs: a.SignalIDs, Witness: a.Witness,
		Status: status, Reviewer: reviewer, DecidedConfidence: decided, Advice: advice,
	})
}

// admitInfraChecked is admitChecked for a netblock or autonomous system the
// admission rule would admit on its own: when the session has a model
// decider, the model's admission admits it and any other answer leaves it
// pending for a person, with the answer as advice; without a model the rule
// admits it as before.
func (h *horizPlugin) admitInfraChecked(ctx context.Context, sess et.Session, j *review.Journal,
	orgEnt *dbt.Entity, org string, a lens.InfrastructureAsset, ev *evaluation) (bool, string) {
	ent := support.ScopeExpansionEntity(ctx, sess, a.AssetType, a.Asset)
	if ent == nil {
		return false, "the asset is not stored"
	}
	if standsInScope(sess, ent) {
		return false, ""
	}
	if !h.mayAdmit(sess) || !h.mayAsk(sess) {
		// past the run's limits (options.expansion): a person decides
		h.recordInfraExpansion(j, orgEnt.ID, org, a, review.ProposalPending, "", 0, nil)
		return false, forPerson
	}

	req := &et.AdmissionRequest{Entity: ent, For: orgEnt, Via: h.name, Confidence: a.Confidence,
		Evidence: signalEvidence(a.SignalIDs, et.StrengthStrong, a.ContributedSignals...), Source: h.source,
		Check: true,
		OnDecided: func(dec *et.AdmissionDecision) {
			byModel := strings.HasPrefix(dec.DecidedBy, "model ")
			if byModel {
				h.askedOne(sess)
			}
			switch {
			case dec.Outcome == et.Admitted:
				h.admittedOne(sess)
				reviewer, conf, advice := review.AutomaticReviewer, 0, (*review.ScopeAdvice)(nil)
				if byModel {
					reviewer, conf, advice = review.DeciderReviewer(dec.DecidedBy), dec.Confidence, scopeAdvice(dec)
				}
				sess.Log().Info("infrastructure correlation widened scope", "type", a.AssetType, "asset", a.Asset,
					"org", org, "confidence", a.Confidence, "signals", strings.Join(a.SignalIDs, ","),
					"decided_by", dec.DecidedBy, slog.Group("plugin", "name", h.name))
				h.recordInfraExpansion(j, orgEnt.ID, org, a, review.ProposalApplied, reviewer, conf, advice)
			case byModel:
				h.recordInfraExpansion(j, orgEnt.ID, org, a, review.ProposalPending, "", 0, scopeAdvice(dec))
				h.say(sess, ev, a.AssetType+" "+a.Asset, "infrastructure correlation left a candidate for review", "",
					"type", a.AssetType, "asset", a.Asset, "org", org, "confidence", a.Confidence,
					"signals", strings.Join(a.SignalIDs, ","), "recorded", j != nil)
			}
		}}
	dec, err := sess.Scope().Admit(req)
	switch {
	case err != nil:
		return false, err.Error()
	case dec.Outcome == et.Admitted:
		return true, ""
	case dec.Outcome == et.Pending || strings.HasPrefix(dec.DecidedBy, "model "):
		return false, forPerson
	}
	return false, strings.TrimSuffix(dec.DecidedBy+": "+dec.Rationale, ": ")
}

// widenScopeToAsset asks the scope to admit a netblock (by CIDR) or
// autonomous system (by number) on the evidence, as widenScopeToDomain does.
// It reports whether the asset was newly admitted, and why when it was not
// (widenWhy).
func (h *horizPlugin) widenScopeToAsset(ctx context.Context, sess et.Session, assetType, asset string, conf int,
	ev ...et.AdmissionEvidence) (bool, string) {
	const unknown = "the asset is not stored"

	// a domain goes through widenScopeToDomain
	if assetType == review.DefaultScopeAssetType {
		return false, unknown
	}
	ent := support.ScopeExpansionEntity(ctx, sess, assetType, asset)
	if ent == nil {
		return false, unknown
	}
	return h.widenWhy(sess, ent, conf, ev...)
}
