// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"context"
	"log/slog"
	"slices"
	"strings"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
	dbt "github.com/owasp-amass/asset-db/types"
)

// forPerson is why admitChecked did not add a candidate it left for a
// person: the model was asked, or is being asked.
const forPerson = "left for a person"

// admitChecked asks the scope to admit a candidate the admission rule would
// admit on its own, flagged to be checked (et.AdmissionRequest.Check): when
// the session has a model decider, the model is asked first, and its
// admission admits the candidate while any other answer leaves it pending
// for a person, with the answer as advice. Without a model the rule admits
// it as before. It reports whether the candidate was admitted now, and why
// not: empty when it stands in scope already, forPerson when it waits for a
// person or for the model's answer.
func (h *horizPlugin) admitChecked(ctx context.Context, sess et.Session, j *review.Journal, orgEnt *dbt.Entity,
	org string, d lens.HorizontalDomain, ev *evaluation) (bool, string) {
	ent, why := h.candidateEntity(ctx, sess, d.Domain)
	if ent == nil {
		return false, why
	}
	if standsInScope(sess, ent) {
		return false, ""
	}
	if !h.mayAdmit(sess) || !h.mayAsk(sess) {
		// past the run's limits (options.expansion): a person decides
		h.recordExpansion(j, orgEnt.ID, org, d, review.ProposalPending, "", 0, nil)
		h.forReview(sess, ev, j, orgEnt, org, d)
		return false, forPerson
	}

	req := &et.AdmissionRequest{Entity: ent, For: orgEnt, Via: h.name, Confidence: d.Confidence,
		Evidence: domainEvidence(d), Source: h.source, Check: true,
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
				sess.Log().Info("horizontal correlation widened scope", "domain", d.Domain, "org", org,
					"confidence", d.Confidence, "signals", strings.Join(d.SignalIDs, ","),
					"decided_by", dec.DecidedBy, slog.Group("plugin", "name", h.name))
				h.recordExpansion(j, orgEnt.ID, org, d, review.ProposalApplied, reviewer, conf, advice)
			case byModel:
				// the model did not confirm what the rule would admit: a
				// person decides, with its answer as advice
				h.recordExpansion(j, orgEnt.ID, org, d, review.ProposalPending, "", 0, scopeAdvice(dec))
				h.forReview(sess, ev, j, orgEnt, org, d)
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

// scopeAdvice is a model's own answer on an admission, whether it made it
// or left it to a person, or nil when no model answered.
func scopeAdvice(dec *et.AdmissionDecision) *review.ScopeAdvice {
	var decision string
	switch dec.Conclusion {
	case et.Admitted:
		decision = review.ScopeAdviceAdmit
	case et.Rejected:
		decision = review.ScopeAdviceReject
	default:
		return nil
	}
	return &review.ScopeAdvice{Model: dec.DecidedBy, Decision: decision, Confidence: dec.Confidence,
		Reason: dec.Rationale}
}

// signalEvidence is the evidence a scored netblock or autonomous system
// carries: its signals, at the strength its group gives them (an
// expansion's are strong, a candidate left for review has only supporting
// ones). A signal in contributed, which rests on assistants' contributions,
// is supporting either way. A domain's evidence is domainEvidence.
func signalEvidence(ids []string, strength string, contributed ...string) []et.AdmissionEvidence {
	ev := make([]et.AdmissionEvidence, 0, len(ids))
	for _, id := range ids {
		s := strength
		if slices.Contains(contributed, id) {
			s = et.StrengthSupporting
		}
		ev = append(ev, et.AdmissionEvidence{Signal: id, Strength: s})
	}
	return ev
}

// widenScopeToDomain asks the scope to admit the registered domain's stored
// FQDN on the evidence. It reports whether the domain was newly admitted
// (false when it is unknown, already in scope, or not admitted).
func (h *horizPlugin) widenScopeToDomain(ctx context.Context, sess et.Session, domain string, conf int,
	ev ...et.AdmissionEvidence) bool {
	return h.widen(sess, h.domainEntity(ctx, sess, domain), conf, ev...)
}

// standsInScope reports whether the stored asset is in the session's
// scope, or was admitted to it.
func standsInScope(sess et.Session, ent *dbt.Entity) bool {
	st := sess.Scope().Standing(ent.Asset)
	return st == et.InScope || st == et.StandingAdmitted
}

// domainEntity returns the stored FQDN of the registered domain, or nil.
func (h *horizPlugin) domainEntity(ctx context.Context, sess et.Session, domain string) *dbt.Entity {
	return support.ScopeExpansionEntity(ctx, sess, review.DefaultScopeAssetType, domain)
}

// admitCandidate asks the scope to admit a candidate domain that has strong
// evidence, as widenScopeToDomain does, and says why when it was not
// admitted (widenWhy).
func (h *horizPlugin) admitCandidate(ctx context.Context, sess et.Session, domain string, conf int,
	ev ...et.AdmissionEvidence) (bool, string) {
	ent, why := h.candidateEntity(ctx, sess, domain)
	if ent == nil {
		return false, why
	}
	return h.widenWhy(sess, ent, conf, ev...)
}
