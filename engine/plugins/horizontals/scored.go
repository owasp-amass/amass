// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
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
	oamdns "github.com/owasp-amass/open-asset-model/dns"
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
	if sess == nil || orgEnt == nil || sess.Done() || !sess.Config().Widens() {
		return
	}
	if _, ok := orgEnt.Asset.(*oamorg.Organization); !ok {
		return
	}
	// as the organization's own handler: never from a privacy proxy, and
	// only for an organization in scope
	if h.isPrivacyProxyOrg(orgEnt) || !h.isEntityInScope(sess, orgEnt) {
		return
	}

	e := &et.Event{Session: sess, Entity: orgEnt}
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
	report, err := lens.FindRelatedDomains(ctx, adapter, oamrepo.Catalog{}, orgEnt.ID)
	if err != nil {
		sess.Log().Error("related domains could not be read", "error", err, slog.Group("plugin", "name", h.name))
		return
	}

	expand, needsReview := lens.HorizontalExpansion(report)
	c := counts{strong: len(expand), review: len(needsReview)}
	notAdded := func(d lens.HorizontalDomain, reason string) {
		h.say(sess, ev, d.Domain, "horizontal correlation did not add a candidate", reason,
			"domain", d.Domain, "org", report.Org, "confidence", d.Confidence)
		if reason == declinedInReview {
			h.unexamine(sess, report.Org, d.Domain)
		}
	}
	j := h.journalFor(sess)
	approved, declined, held := personScopeDecisions(j)
	for _, d := range expand {
		id := review.ScopeExpansionID(orgEnt.ID, "", d.Domain)
		if declined[id] {
			notAdded(d, declinedInReview)
			continue
		}
		added, why := h.admitCandidate(ctx, sess, d.Domain, d.Confidence,
			signalEvidence(d.SignalIDs, et.StrengthStrong, d.ContributedSignals...)...)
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
			h.forReview(sess, ev, j, report.Org, d)
			continue
		}
		if e, ok := approved[id]; ok {
			if h.widenScopeToDomain(ctx, sess, d.Domain, d.Confidence,
				append(signalEvidence(d.SignalIDs, et.StrengthSupporting), reviewApproval(e))...) {
				sess.Log().Info("horizontal correlation widened scope", "domain", d.Domain, "org", report.Org,
					"decided_by", e.Reviewer, slog.Group("plugin", "name", h.name))
			}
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
			if perr == nil && prob >= scorer.Threshold() && !lens.OneSidedEvidence(d.SignalIDs) {
				ev := append(signalEvidence(d.SignalIDs, et.StrengthSupporting), et.AdmissionEvidence{
					Signal: "horizontal-model", Strength: et.StrengthStrong,
					Detail: fmt.Sprintf("model %s: probability %.2f", scorer.ModelName(), prob)})
				if h.widenScopeToDomain(ctx, sess, d.Domain, int(prob*100), ev...) {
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

// forReview logs that a candidate domain waits for a person: its evidence
// alone does not admit it. Without a review journal nothing records it, so
// the log line is all there is of it, and says so. The candidate is then
// examined, for the evidence its registration and its addresses give.
func (h *horizPlugin) forReview(sess et.Session, ev *evaluation, j *review.Journal, org string, d lens.HorizontalDomain) {
	h.say(sess, ev, d.Domain, "horizontal correlation left a candidate for review", "",
		"domain", d.Domain, "org", org, "confidence", d.Confidence,
		"signals", strings.Join(d.SignalIDs, ","), "recorded", j != nil)
	h.examine(sess, org, d.Domain)
}

// examine has the scope examine a candidate left for review
// (et.StandingExamined): the handlers that ask only a registry or a resolver
// look up its registration and resolve its name, and nothing connects to it.
// A later pass reads what they stored, and admits the candidate when the
// registration names the organization. The scope marks a domain once, so a
// candidate found again by a later pass is not queued again.
func (h *horizPlugin) examine(sess et.Session, org, domain string) {
	ctx, cancel := context.WithTimeout(sess.Ctx(), 30*time.Second)
	defer cancel()

	ent, _ := h.candidateEntity(ctx, sess, domain)
	if ent != nil && sess.Scope().Examine(ent) {
		sess.Log().Info("horizontal correlation examines a candidate", "domain", domain, "org", org,
			slog.Group("plugin", "name", h.name))
	}
}

// decideOpenCandidate sends a candidate with only supporting evidence to the
// scope for the organization. When the main model decides admissions, it
// decides this one on its own: an admission, or a rejection at
// ai.DefaultAdmissionConfidence or above, is recorded as an automatic
// decision the user is told of and can undo; a less certain answer is kept
// as advice on the candidate, which waits in the journal for a person, as
// it does when no model decides.
func (h *horizPlugin) decideOpenCandidate(ctx context.Context, sess et.Session, j *review.Journal,
	orgEnt *dbt.Entity, org string, d lens.HorizontalDomain, ev *evaluation) {
	pending := func(advice *review.ScopeAdvice) {
		h.recordExpansion(j, orgEnt.ID, org, d, review.ProposalPending, "", 0, advice)
		h.forReview(sess, ev, j, org, d)
	}

	ent := h.domainEntity(ctx, sess, d.Domain)
	if ent == nil {
		pending(nil)
		return
	}
	if st := sess.Scope().Standing(ent.Asset); st == et.InScope || st == et.StandingAdmitted {
		return
	}

	req := &et.AdmissionRequest{Entity: ent, For: orgEnt, Via: h.name, Confidence: d.Confidence,
		Evidence: signalEvidence(d.SignalIDs, et.StrengthSupporting), Source: h.source,
		OneSided: lens.OneSidedEvidence(d.SignalIDs),
		OnDecided: func(dec *et.AdmissionDecision) {
			if dec.Outcome != et.Admitted {
				// a model's answer goes with it, for the person and the
				// horizontal classifier
				advice := scopeAdvice(dec)
				if advice != nil && advice.Decision == review.ScopeAdviceReject &&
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
			sess.Log().Info("horizontal correlation widened scope", "domain", d.Domain, "org", org,
				"confidence", dec.Confidence, "reason", dec.Rationale, "decided_by", dec.DecidedBy,
				slog.Group("plugin", "name", h.name))
			// An amass-ai-prefixed reviewer marks this an automatic decision,
			// so the reevaluation sweep can reconsider it.
			h.recordExpansion(j, orgEnt.ID, org, d, review.ProposalApplied, review.DeciderReviewer(dec.DecidedBy),
				dec.Confidence, nil)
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

// scopeAdvice is a model's own answer on an admission it did not make, or
// nil when no model answered.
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

// personScopeDecisions are the scope expansions a person approved, which a
// run that finds the candidate again admits on that approval, those a
// person rejected or retracted, which no enumeration widens its scope to
// again, and those a person held for review by retracting the model's
// automatic rejection, which no model decides again.
func personScopeDecisions(j *review.Journal) (map[string]review.ScopeExpansion, map[string]bool, map[string]bool) {
	if j == nil {
		return nil, nil, nil
	}
	approved, _ := j.ApprovedScopeExpansions()
	declined, _ := j.DeclinedScopeExpansions()
	held, _ := j.HeldScopeExpansions()
	return approved, declined, held
}

// reviewApproval is the evidence a person's approval of an expansion gives.
func reviewApproval(e review.ScopeExpansion) et.AdmissionEvidence {
	return et.AdmissionEvidence{Signal: "review-approved", Strength: et.StrengthStrong,
		Detail: "approved in review by " + e.Reviewer}
}

// signalEvidence is the evidence a scored candidate carries: its signals, at
// the strength its group gives them (an expansion's are strong, a candidate
// left for review has only supporting ones). A signal in contributed, which
// rests on assistants' contributions, is supporting either way.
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

// domainEntity returns the stored FQDN of the registered domain, or nil.
func (h *horizPlugin) domainEntity(ctx context.Context, sess et.Session, domain string) *dbt.Entity {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return nil
	}

	ents, err := sess.DB().FindEntitiesByContent(ctx, oam.FQDN, time.Time{}, 1, dbt.ContentFilters{"name": domain})
	if err != nil || len(ents) != 1 {
		return nil
	}
	return ents[0]
}

// unexamine ends the examination of a candidate that a person, the
// horizontal classifier or the model rejected: the lookups stop for it and
// for the names under it. A candidate a person later takes back for review
// is examined again.
func (h *horizPlugin) unexamine(sess et.Session, org, domain string) {
	if sess.Scope().Unexamine(domain) {
		sess.Log().Info("horizontal correlation stopped examining a candidate", "domain", domain, "org", org,
			slog.Group("plugin", "name", h.name))
	}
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

// candidateEntity returns the stored FQDN of a candidate domain, or says why
// there is none. A candidate can be a domain only names under it are stored
// for, as when a certificate of the organization is for a host of a domain
// not seen before; its own name is stored then, since the scope admits and
// examines stored assets.
func (h *horizPlugin) candidateEntity(ctx context.Context, sess et.Session, domain string) (*dbt.Entity, string) {
	if ent := h.domainEntity(ctx, sess, domain); ent != nil {
		return ent, ""
	}

	name := strings.ToLower(strings.TrimSpace(domain))
	if name == "" {
		return nil, "the candidate has no name"
	}
	fq, err := support.CreateAsset(ctx, sess, &oamdns.FQDN{Name: name}, h.source)
	if err != nil || fq == nil {
		return nil, "the domain name could not be stored"
	}
	return fq, ""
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
	report, err := lens.FindRelatedInfrastructure(ctx, adapter, orgEnt.ID)
	if err != nil {
		sess.Log().Error("related infrastructure could not be read", "error", err,
			slog.Group("plugin", "name", h.name))
		return
	}

	expand, needsReview := lens.InfrastructureExpansion(report)
	c := counts{strong: len(expand), review: len(needsReview)}
	notAdded := func(a lens.InfrastructureAsset, reason string) {
		h.say(sess, ev, a.AssetType+" "+a.Asset, "infrastructure correlation did not add a candidate", reason,
			"type", a.AssetType, "asset", a.Asset, "org", report.Org, "confidence", a.Confidence)
	}
	j := h.journalFor(sess)
	approved, declined, _ := personScopeDecisions(j)
	for _, a := range expand {
		id := review.ScopeExpansionID(orgEnt.ID, a.AssetType, a.Asset)
		if declined[id] {
			notAdded(a, declinedInReview)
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
			h.recordInfraExpansion(j, orgEnt.ID, report.Org, a, review.ProposalApplied, review.AutomaticReviewer)
		}
	}
	for _, a := range needsReview {
		id := review.ScopeExpansionID(orgEnt.ID, a.AssetType, a.Asset)
		if declined[id] {
			notAdded(a, declinedInReview)
			continue
		}
		if e, ok := approved[id]; ok {
			if added, _ := h.widenScopeToAsset(ctx, sess, a.AssetType, a.Asset, a.Confidence,
				append(signalEvidence(a.SignalIDs, et.StrengthSupporting), reviewApproval(e))...); added {
				sess.Log().Info("infrastructure correlation widened scope", "type", a.AssetType, "asset", a.Asset,
					"org", report.Org, "decided_by", e.Reviewer, slog.Group("plugin", "name", h.name))
			}
			continue
		}
		h.recordInfraExpansion(j, orgEnt.ID, report.Org, a, review.ProposalPending, "")
		h.say(sess, ev, a.AssetType+" "+a.Asset, "infrastructure correlation left a candidate for review", "",
			"type", a.AssetType, "asset", a.Asset, "org", report.Org, "confidence", a.Confidence,
			"signals", strings.Join(a.SignalIDs, ","), "recorded", j != nil)
	}

	h.summarize(sess, ev, "infrastructure correlation evaluated", report.Org, c)
}

func (h *horizPlugin) recordInfraExpansion(j *review.Journal, orgID, org string, a lens.InfrastructureAsset,
	status, reviewer string) {
	if j == nil {
		return
	}
	_ = j.RecordScopeExpansion(review.ScopeExpansion{
		OrgID: orgID, Org: org, AssetType: a.AssetType, Asset: a.Asset,
		Confidence: a.Confidence, Signals: a.Signals, SignalIDs: a.SignalIDs, Witness: a.Witness,
		Status: status, Reviewer: reviewer,
	})
}

// widenScopeToAsset asks the scope to admit a netblock (by CIDR) or
// autonomous system (by number) on the evidence, as widenScopeToDomain does.
// It reports whether the asset was newly admitted, and why when it was not
// (widenWhy).
func (h *horizPlugin) widenScopeToAsset(ctx context.Context, sess et.Session, assetType, asset string, conf int,
	ev ...et.AdmissionEvidence) (bool, string) {
	const unknown = "the asset is not stored"

	asset = strings.ToLower(strings.TrimSpace(asset))
	if asset == "" {
		return false, unknown
	}

	var otype oam.AssetType
	var filter dbt.ContentFilters
	switch assetType {
	case "Netblock":
		otype, filter = oam.Netblock, dbt.ContentFilters{"cidr": asset}
	case "AutonomousSystem":
		n, err := strconv.Atoi(asset)
		if err != nil {
			return false, unknown
		}
		otype, filter = oam.AutonomousSystem, dbt.ContentFilters{"number": n}
	default:
		return false, unknown
	}

	ents, err := sess.DB().FindEntitiesByContent(ctx, otype, time.Time{}, 1, filter)
	if err != nil || len(ents) != 1 {
		return false, unknown
	}
	return h.widenWhy(sess, ents[0], conf, ev...)
}

// journalFor returns the review journal automatic attribution uses, so scored
// scope expansions are recorded alongside the other AI decisions, or nil when
// attribution (and therefore the journal) is off.
func (h *horizPlugin) journalFor(sess et.Session) *review.Journal {
	return support.ReviewJournal(sess, h.lookup)
}
