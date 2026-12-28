// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// expandRelatedDomains is the scored replacement for the single-signal domain
// expansion the handlers used to do. For an in-scope organization it scores the
// registered domains the horizontal signals tie to it (internal/lens: shared
// registrant, certificate subject, name server, official website, with privacy-
// proxy and provider/CDN values excluded and corroborating signals combined),
// adds the strongly-supported ones to scope, and records every decision in the
// review journal so it is auditable and can be reconsidered (the reevaluation
// sweep). Candidates with only corroboration are left as pending proposals for a
// person. Scope is never grown when the expansion policy admits nothing. It
// runs again as the session stores more about the organization (evaluate),
// and logs what it concluded about each candidate.
func (h *horizPlugin) expandRelatedDomains(e *et.Event, orgEnt *dbt.Entity) {
	sess := e.Session
	if !h.expands(sess, orgEnt, oam.FQDN) {
		return
	}
	h.evaluate(sess, orgEnt, passDomains, func(ev *evaluation) { h.scoreRelatedDomains(sess, orgEnt, ev) })
}

// evidenceStored scores an organization in scope again, because a collector
// has stored something about it (support.OrgEvidenceStored): what a
// collector is answered arrives minutes after the organization came by,
// with no event that names the organization. The runs are paced like any
// other (evaluate), so several collectors answering close together make one
// run, not one each.
func (h *horizPlugin) evidenceStored(sess et.Session, orgEnt *dbt.Entity) {
	if sess == nil || orgEnt == nil || sess.Done() || !sess.Config().Widens() ||
		!sess.Config().SourceFilter.Allows(h.name) {
		return
	}
	if _, ok := orgEnt.Asset.(*oamorg.Organization); !ok {
		return
	}
	// as the organization's own handler: never from a privacy proxy, and
	// only for an organization in scope, or one whose official website is
	if h.isPrivacyProxyOrg(orgEnt) {
		return
	}
	e := &et.Event{Session: sess, Entity: orgEnt}
	if !h.isEntityInScope(sess, orgEnt) {
		h.expandFromWebsite(e, orgEnt)
		return
	}

	h.expandRelatedDomains(e, orgEnt)
	h.expandRelatedInfrastructure(e, orgEnt)
}

// expands reports whether the scored expansion may go from the organization
// to assets of the type: the expansion policy admits something, and the
// configuration has the transformation for this plugin.
func (h *horizPlugin) expands(sess et.Session, orgEnt *dbt.Entity, to oam.AssetType) bool {
	if !sess.Config().Widens() || orgEnt == nil {
		return false
	}
	if _, ok := orgEnt.Asset.(*oamorg.Organization); !ok {
		return false
	}
	_, err := support.TTLStartTime(sess.Config(), string(oam.Organization), string(to), h.name)
	return err == nil
}

// scoreRelatedDomains is one run of the domain pass for the organization.
func (h *horizPlugin) scoreRelatedDomains(sess et.Session, orgEnt *dbt.Entity, ev *evaluation) {
	ctx, cancel := context.WithTimeout(sess.Ctx(), time.Minute)
	defer cancel()

	adapter := oamrepo.New(sess.DB(), sess.Config())
	// the domains in scope are the organization's own; a registrant's text
	// alone makes a domain a candidate, not an anchor. What only a domain the
	// expansion admitted by itself vouches for is weighed as supporting, so a
	// wrong admission does not admit more on its own.
	ctx = lens.WithUnvetted(ctx, h.journalFor(sess).UnvettedDomains())
	// a tag carried by a domain admitted for another organization is shared
	ctx = lens.WithDomainOwners(ctx, h.journalFor(sess).DomainOwners())
	report, err := lens.FindRelatedDomainsAnchored(ctx, adapter, oamrepo.Catalog{}, orgEnt.ID, sess.Scope().Domains())
	if err != nil {
		sess.Log().Error("related domains could not be read", "error", err, slog.Group("plugin", "name", h.name))
		return
	}

	expand, needsReview := lens.HorizontalExpansion(report)
	c := countsOf(len(expand), len(needsReview))
	// the domains the organization's homepages link to without its name are
	// examined like a candidate left for review, so their archived
	// homepages are read and a later pass can tell whether they answer
	for _, d := range report.Leads {
		h.examine(sess, orgEnt, report.Org, d)
	}
	notAdded := func(d lens.HorizontalDomain, reason string) {
		h.say(sess, ev, d.Domain, "horizontal correlation did not add a candidate", reason,
			"domain", d.Domain, "org", report.Org, "confidence", d.Confidence)
		if reason == declinedInReview {
			h.unexamine(sess, report.Org, d.Domain)
		}
	}
	j := h.journalFor(sess)
	approved, declined, held := support.PersonScopeDecisions(j)
	// what a model rejected stays rejected, unless the candidate gained a
	// signal since: a later pass does not put it back for review
	rejected := support.ModelRejections(j)
	// what the rule admitted in an earlier run stays admitted
	var earlier map[string]review.ScopeExpansion
	if j != nil {
		earlier, _ = j.AutomaticScopeExpansions()
	}
	for _, d := range expand {
		id := review.ScopeExpansionID(orgEnt.ID, "", d.Domain)
		if declined[id] {
			notAdded(d, declinedInReview)
			continue
		}
		_, personApproved := approved[id]
		if _, admittedBefore := earlier[id]; !personApproved && !admittedBefore {
			// the rule would admit it: a model, when the session has one,
			// confirms it first
			switch added, why := h.admitChecked(ctx, sess, j, orgEnt, report.Org, d, ev); {
			case added:
				c.added++
			case why == "":
				c.inScope++
			case why != forPerson:
				notAdded(d, why)
			}
			continue
		}
		added, why := h.admitCandidate(ctx, sess, d.Domain, d.Confidence, domainEvidence(d)...)
		if !added {
			if why == "" {
				c.inScope++
			} else {
				notAdded(d, why)
			}
			continue
		}
		c.added++
		sess.Log().Info("horizontal correlation widened scope",
			"domain", d.Domain, "org", report.Org, "confidence", d.Confidence,
			"signals", strings.Join(d.SignalIDs, ","), slog.Group("plugin", "name", h.name))
		if _, ok := approved[id]; !ok {
			h.recordExpansion(j, orgEnt.ID, report.Org, d, review.ProposalApplied, review.AutomaticReviewer, 0, nil)
		}
	}
	// Corroboration-only candidates: a person's approval or a trained model may
	// promote one to a scope expansion; otherwise it is proposed for a person,
	// never auto-added.
	scorer := h.horizontalScorer(sess)
	for _, d := range needsReview {
		id := review.ScopeExpansionID(orgEnt.ID, "", d.Domain)
		if declined[id] {
			notAdded(d, declinedInReview)
			continue
		}
		if held[id] {
			// a person undid the model's rejection: it waits for them
			h.forReview(sess, ev, j, orgEnt, report.Org, d)
			continue
		}
		if r, ok := rejected[id]; ok && r.Covers(d.SignalIDs) {
			notAdded(d, rejectedByModel(r))
			continue
		}
		// What is in scope stays there, whatever its evidence says now. A
		// domain that was admitted is one of the organization's own from
		// then on, and a signal that names other domains (the reverse DNS
		// of its networks) names it no longer.
		if ent := h.domainEntity(ctx, sess, d.Domain); ent != nil && standsInScope(sess, ent) {
			c.review--
			c.inScope++
			continue
		}
		if e, ok := approved[id]; ok {
			if h.widenScopeToDomain(ctx, sess, d.Domain, d.Confidence,
				append(domainEvidence(d), support.ReviewApproval(e))...) {
				sess.Log().Info("horizontal correlation widened scope", "domain", d.Domain, "org", report.Org,
					"decided_by", e.Reviewer, slog.Group("plugin", "name", h.name))
			}
			continue
		}
		if _, ok := earlier[id]; ok {
			if h.widenScopeToDomain(ctx, sess, d.Domain, d.Confidence, append(domainEvidence(d),
				et.AdmissionEvidence{Signal: et.SignalEarlierDecision, Strength: et.StrengthStrong,
					Detail: "admitted by the rule in an earlier run"})...) {
				sess.Log().Info("horizontal correlation widened scope", "domain", d.Domain, "org", report.Org,
					"decided_by", "an earlier run", slog.Group("plugin", "name", h.name))
			}
			continue
		}
		if d.UnvettedOnly || d.Benched != "" {
			// found only through domains the expansion admitted by itself,
			// or benched (expired, held, parked): a person decides, not the
			// classifier or a model, so one admission that went wrong does
			// not grow the scope on its own, and a name not in use is not
			// added as the organization's
			h.recordExpansion(j, orgEnt.ID, report.Org, d, review.ProposalPending, "", 0, nil)
			h.forReview(sess, ev, j, orgEnt, report.Org, d)
			continue
		}
		if scorer != nil {
			prob, perr := scorer.Probability(d.SignalIDs, d.Confidence)
			if conf, rejects := scorer.RejectsAt(prob); perr == nil && rejects {
				sess.Log().Info("horizontal correlation rejected", "domain", d.Domain, "org", report.Org,
					"probability", prob, "decided_by", "model", slog.Group("plugin", "name", h.name))
				// an automatic decision, as the main model's rejections are
				h.recordExpansion(j, orgEnt.ID, report.Org, d, review.ProposalRejected,
					review.ClassifierReviewer(scorer.ModelName()), conf, nil)
				h.unexamine(sess, report.Org, d.Domain)
				continue
			}
			// one party's word alone is not admitted on a model's say-so
			if perr == nil && prob >= scorer.Threshold() && !lens.OneSidedEvidence(d.SignalIDs) && h.mayAdmit(sess) {
				ev := append(domainEvidence(d), et.AdmissionEvidence{
					Signal: "horizontal-model", Strength: et.StrengthStrong,
					Detail: fmt.Sprintf("model %s: probability %.2f", scorer.ModelName(), prob)})
				if h.widenScopeToDomain(ctx, sess, d.Domain, int(prob*100), ev...) {
					h.admittedOne(sess)
					sess.Log().Info("horizontal correlation widened scope",
						"domain", d.Domain, "org", report.Org, "probability", prob, "decided_by", "model",
						slog.Group("plugin", "name", h.name))
					// An amass-ai-prefixed reviewer marks this an automatic
					// decision, so the reevaluation sweep can reconsider it;
					// "classifier" keeps it apart from the main model's.
					h.recordExpansion(j, orgEnt.ID, report.Org, d, review.ProposalApplied,
						review.ClassifierReviewer(scorer.ModelName()), int(prob*100), nil)
				}
				continue
			}
		}
		h.decideOpenCandidate(ctx, sess, j, orgEnt, report.Org, d, ev)
	}

	h.summarize(sess, ev, "horizontal correlation evaluated", report.Org, c)
}

// declinedInReview is why a candidate a person rejected or retracted is not
// added.
const declinedInReview = "declined in review"

// rejectedByModel is why a candidate a model or classifier rejected, and
// found again on no new signal, is not added or left for review again.
func rejectedByModel(r review.ScopeExpansion) string {
	return "rejected by " + strings.TrimSuffix(strings.TrimPrefix(r.Reviewer, review.InferenceSource+" ("), ")") +
		"; a person can still approve it"
}

// forReview logs that a candidate domain waits for a person: its evidence
// alone does not admit it. Without a review journal nothing records it, so
// the log line is all there is of it, and says so. The candidate is then
// examined, for the evidence its registration and its addresses give.
func (h *horizPlugin) forReview(sess et.Session, ev *evaluation, j *review.Journal, orgEnt *dbt.Entity, org string,
	d lens.HorizontalDomain) {
	h.say(sess, ev, d.Domain, "horizontal correlation left a candidate for review", "",
		"domain", d.Domain, "org", org, "confidence", d.Confidence,
		"signals", strings.Join(d.SignalIDs, ","), "recorded", j != nil)
	h.examine(sess, orgEnt, org, d.Domain)
}

// decideOpenCandidate sends a candidate the admission rule left for review
// to the scope for the organization. When the main model decides
// admissions, it decides this one on its own: an admission, or a rejection
// at ai.DefaultAdmissionConfidence or above, is recorded as an automatic
// decision the user is told of and can undo; a less certain answer is kept
// as advice on the candidate, which waits in the journal for a person, as
// it does when no model decides. Its answer is advice only, whatever its
// confidence, when the evidence is one party's word (its admission) or
// includes a strong signal (its rejection).
func (h *horizPlugin) decideOpenCandidate(ctx context.Context, sess et.Session, j *review.Journal,
	orgEnt *dbt.Entity, org string, d lens.HorizontalDomain, ev *evaluation) {
	pending := func(advice *review.ScopeAdvice) {
		h.recordExpansion(j, orgEnt.ID, org, d, review.ProposalPending, "", 0, advice)
		h.forReview(sess, ev, j, orgEnt, org, d)
	}

	ent := h.domainEntity(ctx, sess, d.Domain)
	if ent == nil {
		pending(nil)
		return
	}
	if standsInScope(sess, ent) {
		return
	}
	if !h.mayAsk(sess) || !h.mayAdmit(sess) {
		// past the run's limits (options.expansion): a person decides
		pending(nil)
		return
	}

	// a candidate with a strong signal waits for a person whatever a model
	// makes of it: the model's rejection is advice too
	_, strong := lens.HorizontalScore(d.SignalIDs, d.Lowered())
	req := &et.AdmissionRequest{Entity: ent, For: orgEnt, Via: h.name, Confidence: d.Confidence,
		Evidence: domainEvidence(d), Source: h.source,
		OneSided: lens.OneSidedEvidence(d.SignalIDs),
		OnDecided: func(dec *et.AdmissionDecision) {
			if strings.HasPrefix(dec.DecidedBy, "model ") {
				h.askedOne(sess)
			}
			if dec.Outcome != et.Admitted {
				// a model's answer goes with it, for the person and the
				// horizontal classifier
				advice := scopeAdvice(dec)
				if advice != nil && advice.Decision == review.ScopeAdviceReject && !strong &&
					dec.Confidence >= ai.DefaultAdmissionConfidence {
					sess.Log().Info("horizontal correlation rejected", "domain", d.Domain, "org", org,
						"confidence", dec.Confidence, "reason", dec.Rationale, "decided_by", dec.DecidedBy,
						slog.Group("plugin", "name", h.name))
					// an automatic decision: a person can approve it instead,
					// or retract it to leave the candidate for review
					h.recordExpansion(j, orgEnt.ID, org, d, review.ProposalRejected, review.DeciderReviewer(dec.DecidedBy),
						dec.Confidence, advice)
					h.unexamine(sess, org, d.Domain)
					return
				}
				pending(advice)
				return
			}
			h.admittedOne(sess)
			sess.Log().Info("horizontal correlation widened scope", "domain", d.Domain, "org", org,
				"confidence", dec.Confidence, "reason", dec.Rationale, "decided_by", dec.DecidedBy,
				slog.Group("plugin", "name", h.name))
			// An amass-ai-prefixed reviewer marks this an automatic decision,
			// so the reevaluation sweep can reconsider it.
			// the model's reason goes with what it applied, so the user can
			// see why
			h.recordExpansion(j, orgEnt.ID, org, d, review.ProposalApplied, review.DeciderReviewer(dec.DecidedBy),
				dec.Confidence, scopeAdvice(dec))
		}}
	if _, err := sess.Scope().Admit(req); err != nil {
		pending(nil)
	}
}

// scorerRefresh is how long a loaded horizontal model is used before the
// journal's newest is loaded again, so a model trained while the engine runs
// is picked up.
const scorerRefresh = 10 * time.Minute

// horizontalScorer returns the newest trained horizontal model for the
// session's review journal (kept in the database or beside the journal's
// file), loaded again every scorerRefresh, or nil when none is trained (then
// the weighted HorizontalScore alone decides).
func (h *horizPlugin) horizontalScorer(sess et.Session) *ai.HorizontalModel {
	j := support.ReviewJournal(sess, h.lookup)
	if j == nil {
		return nil
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if c, ok := h.scorers[j]; ok && time.Since(c.at) < scorerRefresh {
		return c.model
	}

	m, err := ai.LoadHorizontalScorer(j)
	if err != nil {
		sess.Log().Error("horizontal model could not be loaded", "error", err, slog.Group("plugin", "name", h.name))
	} else if m != nil && (h.scorers[j].model == nil || h.scorers[j].model.ModelName() != m.ModelName()) {
		sess.Log().Info("horizontal expansion adjudicated by a model", "model", m.ModelName(),
			slog.Group("plugin", "name", h.name))
	}
	h.scorers[j] = scorerEntry{model: m, at: time.Now()}
	return m
}

// recordExpansion records a domain expansion; decided is the confidence of
// the decider that applied it (a model or the horizontal classifier), 0 for
// the rules or a pending one, and advice a model's answer on a pending one.
func (h *horizPlugin) recordExpansion(j *review.Journal, orgID, org string, d lens.HorizontalDomain,
	status, reviewer string, decided int, advice *review.ScopeAdvice) {
	if j == nil {
		return
	}
	_ = j.RecordScopeExpansion(review.ScopeExpansion{
		OrgID: orgID, Org: org, AssetType: review.DefaultScopeAssetType, Asset: d.Domain,
		Confidence: d.Confidence, Signals: d.Signals, SignalIDs: d.SignalIDs, Witness: d.Witness,
		Status: status, Reviewer: reviewer, DecidedConfidence: decided, Advice: advice,
	})
}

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

// journalFor returns the review journal automatic attribution uses, so scored
// scope expansions are recorded alongside the other AI decisions, or nil when
// attribution (and therefore the journal) is off.
func (h *horizPlugin) journalFor(sess et.Session) *review.Journal {
	return support.ReviewJournal(sess, h.lookup)
}
