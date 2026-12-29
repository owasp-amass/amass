// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scope_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/sessions/scope"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/voices"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// decider admits or rejects every request, at once or later.
type decider struct {
	outcome et.AdmissionOutcome
	later   chan et.AdmissionOutcome // when set, the verdict waits for a value
	calls   int
}

func (d *decider) Name() string { return "test-decider" }

func (d *decider) Decide(_ context.Context, _ et.Session, _ *et.AdmissionRequest) (et.AdmissionVerdict, bool, error) {
	d.calls++
	if d.later == nil {
		return et.AdmissionVerdict{Outcome: d.outcome, Confidence: 90, Rationale: "test"}, true, nil
	}
	return et.AdmissionVerdict{Outcome: et.Pending, Later: func(ctx context.Context) (et.AdmissionVerdict, error) {
		select {
		case o := <-d.later:
			return et.AdmissionVerdict{Outcome: o, Confidence: 80, Rationale: "decided later", Conclusion: o}, nil
		case <-ctx.Done():
			return et.AdmissionVerdict{}, ctx.Err()
		}
	}}, true, nil
}

func request(t *testing.T, sess *plugintest.Session, name, signal string) *et.AdmissionRequest {
	t.Helper()
	return &et.AdmissionRequest{Entity: sess.Asset(t, &oamdns.FQDN{Name: name}), Via: "Organization->FQDN",
		Evidence: []et.AdmissionEvidence{{Signal: signal}}}
}

func TestAdmitByMatchingAndPolicy(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.Scope().AddDomain("example.com")

	d, err := sess.Scope().Admit(request(t, sess, "www.example.com", "any"))
	if err != nil || d.Outcome != et.Admitted || d.DecidedBy != "matching" {
		t.Fatalf("a name under an in-scope domain: %+v, %v", d, err)
	}
	if got := sess.Scope().Standing(&oamdns.FQDN{Name: "www.example.com"}); got != et.InScope {
		t.Errorf("standing = %s, want in_scope", got)
	}

	// With no decider, evidence decides: supporting evidence alone is left
	// for review, strong evidence admits.
	d, _ = sess.Scope().Admit(request(t, sess, "other.org", "shared-favicon"))
	if d.Outcome != et.Rejected || d.DecidedBy != "evidence" {
		t.Errorf("supporting evidence: %+v", d)
	}
	strong := request(t, sess, "other.org", "shared-registrant-org")
	strong.Evidence[0].Strength = et.StrengthStrong
	if d, _ = sess.Scope().Admit(strong); d.Outcome != et.Admitted || d.DecidedBy != "evidence" {
		t.Errorf("strong evidence: %+v", d)
	}

	// A policy that never admits keeps the scope as given, whatever a decider
	// would say.
	sess.Scope().(*scope.Scope).SetAdmissionDeciders(&decider{outcome: et.Admitted})
	sess.TTL(60)
	sess.Config().ApplyStrictPolicy()
	d, _ = sess.Scope().Admit(request(t, sess, "strict.org", "shared-registrant-org"))
	if d.Outcome != et.Rejected || !strings.Contains(d.Rationale, "never admits") {
		t.Errorf("strict policy: %+v", d)
	}
}

// Every path meets the policy's confidence: a scored request below it is
// refused, and a rule with no score is counted as certain.
func TestAdmissionMeetsThePolicy(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Config().Transformations["fqdn->all"].Confidence = 90

	low := request(t, sess, "low.org", "shared-registrant-org")
	low.Evidence[0].Strength, low.Confidence = et.StrengthStrong, 80
	if d, _ := sess.Scope().Admit(low); d.Outcome != et.Rejected || !strings.Contains(d.Rationale, "below the policy's 90") {
		t.Errorf("a score below the policy: %+v", d)
	}
	rule := request(t, sess, "rule.org", et.SignalSharedContactRecord)
	rule.Evidence[0].Strength = et.StrengthStrong
	if d, _ := sess.Scope().Admit(rule); d.Outcome != et.Admitted || d.Confidence != 100 {
		t.Errorf("a rule with no score: %+v", d)
	}
}

func TestAdmitByDecider(t *testing.T) {
	sess := plugintest.NewSession(t)
	sc := sess.Scope().(*scope.Scope)
	dec := &decider{outcome: et.Rejected}
	var recorded []*et.AdmissionDecision
	sc.SetAdmissionDeciders(dec)
	sc.SetAdmissionRecorder(func(d *et.AdmissionDecision) { recorded = append(recorded, d) })

	first, _ := sc.Admit(request(t, sess, "related.org", "shared-registrant-org"))
	if first.Outcome != et.Rejected || first.DecidedBy != "test-decider" {
		t.Fatalf("decision = %+v", first)
	}
	// The same evidence is not decided again.
	again, _ := sc.Admit(request(t, sess, "related.org", "shared-registrant-org"))
	if again.ID != first.ID || dec.calls != 1 {
		t.Errorf("the same evidence was decided again: %d calls", dec.calls)
	}

	// New evidence is.
	dec.outcome = et.Admitted
	d, _ := sc.Admit(request(t, sess, "related.org", "cert-subject-org"))
	if d.Outcome != et.Admitted || dec.calls != 2 {
		t.Fatalf("new evidence: %+v, %d calls", d, dec.calls)
	}
	if got := sc.Standing(&oamdns.FQDN{Name: "www.related.org"}); got != et.StandingAdmitted {
		t.Errorf("an admitted domain joins the scope, as admitted: standing %s", got)
	}
	if !sess.Backlog().Has(d.Request.Entity) {
		t.Error("an admitted asset is queued for another look")
	}
	if len(recorded) != 2 || recorded[1].ID != d.ID {
		t.Errorf("recorded %d decisions", len(recorded))
	}
}

func TestAdmitLater(t *testing.T) {
	sess := plugintest.NewSession(t)
	sc := sess.Scope().(*scope.Scope)
	dec := &decider{later: make(chan et.AdmissionOutcome)}
	sc.SetAdmissionDeciders(dec)

	d, _ := sc.Admit(request(t, sess, "maybe.org", "shared-analytics-id"))
	if d.Outcome != et.Pending || sc.Standing(&oamdns.FQDN{Name: "maybe.org"}) != et.StandingPending {
		t.Fatalf("decision = %+v", d)
	}
	if sess.Stats().Background() != 1 {
		t.Errorf("a pending decision is background work: %d", sess.Stats().Background())
	}

	var wg sync.WaitGroup
	wg.Add(1)
	var got *et.AdmissionDecision
	if !sc.Await(d.ID, func(made *et.AdmissionDecision) { got = made; wg.Done() }) {
		t.Fatal("Await refused a pending decision")
	}
	dec.later <- et.Admitted
	wg.Wait()

	if got.Outcome != et.Admitted || got.ID != d.ID || sc.Decision(d.ID).Outcome != et.Admitted ||
		got.Conclusion != et.Admitted {
		t.Errorf("decided %+v", got)
	}
	if sc.Await(d.ID, func(*et.AdmissionDecision) {}) {
		t.Error("Await accepted a decision already made")
	}
	waitFor(t, func() bool { return sess.Stats().Background() == 0 })
}

func TestAdmitLaterTimesOut(t *testing.T) {
	defer func(d time.Duration) { scope.AdmissionTimeout = d }(scope.AdmissionTimeout)
	scope.AdmissionTimeout = 20 * time.Millisecond

	sess := plugintest.NewSession(t)
	sc := sess.Scope().(*scope.Scope)
	sc.SetAdmissionDeciders(&decider{later: make(chan et.AdmissionOutcome)})

	d, _ := sc.Admit(request(t, sess, "slow.org", "shared-favicon"))
	waitFor(t, func() bool { return sc.Decision(d.ID).Outcome != et.Pending })
	if made := sc.Decision(d.ID); made.Outcome != et.Rejected || !strings.Contains(made.Rationale, "undecided") {
		t.Errorf("an undecided request: %+v", made)
	}
}

// panicking is a decider whose later answer panics, as one would that met
// evidence it could not read.
type panicking struct{}

func (panicking) Name() string { return "test-panicking" }

func (panicking) Decide(context.Context, et.Session, *et.AdmissionRequest) (et.AdmissionVerdict, bool, error) {
	return et.AdmissionVerdict{Outcome: et.Pending, Later: func(context.Context) (et.AdmissionVerdict, error) {
		panic("the decider met evidence it could not read")
	}}, true, nil
}

// A decider that panics while it decides does not stop the engine, and its
// asset is not left being decided: the request is refused as undecided,
// and the session's count of background work is settled.
func TestAdmitLaterSurvivesAPanic(t *testing.T) {
	sess := plugintest.NewSession(t)
	sc := sess.Scope().(*scope.Scope)
	sc.SetAdmissionDeciders(panicking{})

	d, _ := sc.Admit(request(t, sess, "broken.example", "shared-favicon"))
	waitFor(t, func() bool { return sc.Decision(d.ID).Outcome != et.Pending })
	if made := sc.Decision(d.ID); made.Outcome != et.Rejected || !strings.Contains(made.Rationale, "the decider failed") {
		t.Errorf("a request whose decider panicked: %+v", made)
	}
	waitFor(t, func() bool { return sess.Stats().Background() == 0 })
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the condition was not met in time")
}

// A decider's admission on evidence that is one party's word is advice: the
// asset is not admitted, whether the decider answers at once or later, and
// its answer is kept as the decision's conclusion. When the other side adds
// evidence, the asset is decided again and can be admitted.
func TestOneSidedEvidenceIsNotAdmittedByADecider(t *testing.T) {
	sess := plugintest.NewSession(t)
	sc := sess.Scope().(*scope.Scope)
	dec := &decider{outcome: et.Admitted}
	sc.SetAdmissionDeciders(dec)

	req := request(t, sess, "related-example.org", "reverse-dns-own-network")
	req.OneSided = true
	d, _ := sc.Admit(req)
	if d.Outcome != et.Rejected || d.Conclusion != et.Admitted || d.DecidedBy != "test-decider" {
		t.Fatalf("a decider's admission on one-sided evidence: %+v", d)
	}
	if got := sc.Standing(&oamdns.FQDN{Name: "related-example.org"}); got != et.StandingRejected {
		t.Errorf("the asset's standing: %s", got)
	}

	late := &decider{later: make(chan et.AdmissionOutcome, 1)}
	sc.SetAdmissionDeciders(late)
	lreq := request(t, sess, "later-example.org", "shared-favicon")
	lreq.OneSided = true
	ld, _ := sc.Admit(lreq)
	late.later <- et.Admitted
	waitFor(t, func() bool { return sc.Decision(ld.ID).Outcome != et.Pending })
	if got := sc.Decision(ld.ID); got.Outcome != et.Rejected || got.Conclusion != et.Admitted {
		t.Errorf("a later admission on one-sided evidence: %+v", got)
	}

	// the candidate's own record now agrees with the organization's
	sc.SetAdmissionDeciders(dec)
	if d, _ := sc.Admit(request(t, sess, "related-example.org", "resolves-into-own-network")); d.Outcome != et.Admitted {
		t.Errorf("evidence from both sides: %+v", d)
	}
}

// An organization named like a registration privacy service is the
// registrant of record for strangers: the policy refuses it whatever the
// evidence and before any decider, and only a person's approval admits it.
func TestAPrivacyServiceIsNotAdmitted(t *testing.T) {
	sess := plugintest.NewSession(t)
	sc := sess.Scope().(*scope.Scope)
	service := sess.Asset(t, &oamorg.Organization{ID: "org-service", Name: "example privacy protect"})
	strong := func(signal string) *et.AdmissionRequest {
		return &et.AdmissionRequest{Entity: service, Via: "Horizontals",
			Evidence: []et.AdmissionEvidence{{Signal: signal, Strength: et.StrengthStrong}}}
	}

	d, err := sc.Admit(strong(et.SignalSharedContactRecord))
	if err != nil || d.Outcome != et.Rejected || d.DecidedBy != "policy" ||
		!strings.Contains(d.Rationale, "privacy service") {
		t.Fatalf("a privacy service on strong evidence: %+v, %v", d, err)
	}
	if got := sc.Standing(service.Asset); got != et.StandingRejected {
		t.Errorf("the service's standing: %s", got)
	}

	dec := &decider{outcome: et.Admitted}
	sc.SetAdmissionDeciders(dec)
	if d, _ := sc.Admit(strong(et.SignalAssociation)); d.Outcome != et.Rejected || dec.calls != 0 {
		t.Errorf("a privacy service is not put to a decider: %+v, %d calls", d, dec.calls)
	}

	sc.SetAdmissionDeciders()
	if d, _ := sc.Admit(strong(et.SignalReviewApproved)); d.Outcome != et.Admitted {
		t.Errorf("a person's approval: %+v", d)
	}

	// an organization with a real name is admitted on the same evidence
	real := &et.AdmissionRequest{Entity: sess.Asset(t, &oamorg.Organization{ID: "org-real", Name: "example university"}),
		Via: "Horizontals", Evidence: []et.AdmissionEvidence{{Signal: et.SignalSharedContactRecord,
			Strength: et.StrengthStrong}}}
	if d, _ := sc.Admit(real); d.Outcome != et.Admitted {
		t.Errorf("a real organization: %+v", d)
	}
}

// Strong evidence that says who is speaking is weighed by the admission
// rule: an authority's is enough alone, any other needs a second party,
// and one party's word is left for review. Strong evidence that names
// nobody is a rule or a decision and admits as it always did.
func TestEvidenceIsWeighedByWhoSpeaks(t *testing.T) {
	sess := plugintest.NewSession(t)
	sc := sess.Scope().(*scope.Scope)
	ev := func(signal, strength, by string) et.AdmissionEvidence {
		return et.AdmissionEvidence{Signal: signal, Strength: strength, AssertedBy: by}
	}
	admit := func(name string, evidence ...et.AdmissionEvidence) *et.AdmissionDecision {
		t.Helper()
		d, err := sc.Admit(&et.AdmissionRequest{Entity: sess.Asset(t, &oamdns.FQDN{Name: name}),
			Via: "Organization->FQDN", Evidence: evidence})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	delegation := ev("name-server-own-domain", et.StrengthStrong, voices.Candidate)
	mail := ev("mx-own-domain", et.StrengthStrong, voices.Candidate)

	d := admit("one-example.org", delegation, mail)
	if d.Outcome != et.Rejected || d.DecidedBy != "evidence" ||
		!strings.Contains(d.Rationale, "only the candidate says so") {
		t.Fatalf("the candidate's word alone: %+v", d)
	}
	d = admit("one-example.org", delegation, mail, ev("reverse-dns-own-network", et.StrengthSupporting, voices.Subject))
	if d.Outcome != et.Admitted || d.DecidedBy != "evidence" {
		t.Errorf("the organization seconds it: %+v", d)
	}

	d = admit("two-example.org", ev("cert-subject-org", et.StrengthStrong, voices.Authority))
	if d.Outcome != et.Admitted {
		t.Errorf("an authority's word: %+v", d)
	}
	d = admit("three-example.org", ev("cert-subject-org", et.StrengthStrong, voices.Authority),
		ev("lookalike-name", et.StrengthNegative, voices.Candidate))
	if d.Outcome != et.Rejected || !strings.Contains(d.Rationale, "counts against it") {
		t.Errorf("a signal against the candidate: %+v", d)
	}
	d = admit("four-example.org", ev("official-website", et.StrengthStrong, voices.Public))
	if d.Outcome != et.Rejected || !strings.Contains(d.Rationale, "only a public source says so") {
		t.Errorf("a public source's word alone: %+v", d)
	}
	// a person's approval names nobody: it admits beside one party's word
	d = admit("four-example.org", ev("official-website", et.StrengthStrong, voices.Public),
		ev(et.SignalReviewApproved, et.StrengthStrong, ""))
	if d.Outcome != et.Admitted {
		t.Errorf("a person's approval: %+v", d)
	}
}

// An organization tied to the scope only through an asset admitted
// automatically is not admitted: an automatic admission that was wrong
// would bring in the organization, and the organization its own assets.
// Once a person approves that asset, the same tie admits it.
func TestAnOrganizationTiedOnlyToAnAutomaticAdmissionWaits(t *testing.T) {
	sess := plugintest.NewSession(t)
	sc := sess.Scope().(*scope.Scope)
	sc.AddDomain("example.com")

	dec := &decider{outcome: et.Admitted}
	sc.SetAdmissionDeciders(dec)
	auto := request(t, sess, "acme.example", "allowed-origin")
	if d, err := sc.Admit(auto); err != nil || d.Outcome != et.Admitted {
		t.Fatalf("the automatic admission: %+v, %v", d, err)
	}
	sc.SetAdmissionDeciders()

	org := sess.Asset(t, &oamorg.Organization{ID: "org-acme", Name: "acme"})
	tied := func(to *dbt.Entity) *et.AdmissionRequest {
		return &et.AdmissionRequest{Entity: org, Via: "Horizontals", Evidence: []et.AdmissionEvidence{
			{Signal: et.SignalAssociation, Strength: et.StrengthStrong, Cites: []*dbt.Entity{to}}}}
	}
	d, err := sc.Admit(tied(auto.Entity))
	if err != nil || d.Outcome != et.Rejected || d.DecidedBy != "policy" ||
		!strings.Contains(d.Rationale, "admitted automatically") {
		t.Fatalf("an organization tied to an automatic admission: %+v, %v", d, err)
	}

	approval := request(t, sess, "acme.example", et.SignalReviewApproved)
	if d, _ := sc.Admit(approval); d.Outcome != et.Admitted {
		t.Fatalf("the approval: %+v", d)
	}
	if d, _ := sc.Admit(tied(auto.Entity)); d.Outcome != et.Admitted {
		t.Errorf("an organization tied to an approved asset: %+v", d)
	}

	// a tie to the scope the run was given admits as before
	given := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	other := &et.AdmissionRequest{Entity: sess.Asset(t, &oamorg.Organization{ID: "org-ex", Name: "example"}),
		Via: "Horizontals", Evidence: []et.AdmissionEvidence{
			{Signal: et.SignalAssociation, Strength: et.StrengthStrong, Cites: []*dbt.Entity{given}}}}
	if d, _ := sc.Admit(other); d.Outcome != et.Admitted {
		t.Errorf("an organization tied to the given scope: %+v", d)
	}
}
