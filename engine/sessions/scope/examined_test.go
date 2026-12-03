// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scope_test

import (
	"fmt"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/sessions/scope"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oamcon "github.com/owasp-amass/open-asset-model/contact"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
)

// A candidate left for review stands as examined, with the names under its
// domain and its registration record; what hangs off the record takes that
// standing. None of it is in the footprint, and marking it queues the
// candidate and the held names under it.
func TestCandidatesAreExamined(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.Scope().AddDomain("example.com")
	sc := sess.Scope().(*scope.Scope)

	// supporting evidence alone: the candidate is left for review
	req := request(t, sess, "related-example.org", "reverse-dns-own-network")
	if d, _ := sc.Admit(req); d.Outcome != et.Rejected {
		t.Fatalf("supporting evidence alone: %+v", d)
	}
	apex := req.Entity
	www := sess.Asset(t, &oamdns.FQDN{Name: "www.related-example.org"})
	sc.Hold(www)

	if !sc.Examine(apex) {
		t.Fatal("a candidate left for review is examined")
	}
	if sc.Examine(apex) || sc.Examine(www) {
		t.Error("a domain is marked once")
	}
	waitFor(t, func() bool { return sess.Backlog().Has(apex) && sess.Backlog().Has(www) })

	dr := sess.Asset(t, &oamreg.DomainRecord{Domain: "related-example.org", Name: "related-example.org", ID: "D-2"})
	cr := sess.Asset(t, &oamcon.ContactRecord{DiscoveredAt: "https://rdap.example/domain/related-example.org"})
	ph := sess.Asset(t, &oamcon.Phone{Raw: "+13155550101", E164: "+13155550101"})
	sess.Edge(t, apex, &oamgen.SimpleRelation{Name: "registration"}, dr)
	sess.Edge(t, dr, &oamgen.SimpleRelation{Name: "registrant_contact"}, cr)
	sess.Edge(t, cr, &oamgen.SimpleRelation{Name: "phone"}, ph)
	for what, ent := range map[string]*dbt.Entity{"the candidate": apex, "a name under it": www,
		"its registration": dr, "the registrant's contact": cr, "the registrant's phone": ph} {
		got := sc.StandingOf(ent)
		if got != et.StandingExamined {
			t.Errorf("%s: %s", what, got)
		}
		if scope.InFootprint(got) {
			t.Errorf("%s is not in the footprint", what)
		}
	}

	other := sess.Asset(t, &oamdns.FQDN{Name: "www.other-example.net"})
	if got := sc.StandingOf(other); got != et.Unconsidered {
		t.Errorf("a name under another domain: %s", got)
	}
}

// Only a registered domain outside the footprint is examined, and a session
// examines a bounded number of them.
func TestWhatIsNotExamined(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.Scope().AddDomain("example.com")
	sess.Scope().AddBlacklist("blocked-example.org")
	sc := sess.Scope().(*scope.Scope)

	for what, name := range map[string]string{
		"a name in scope":                "www.example.com",
		"a name no registry holds":       "printer.example-internal",
		"a name the blacklist keeps out": "www.blocked-example.org",
	} {
		if sc.Examine(sess.Asset(t, &oamdns.FQDN{Name: name})) {
			t.Errorf("%s was examined", what)
		}
	}
	if sc.Examine(sess.Asset(t, &oamreg.DomainRecord{Domain: "related-example.org", ID: "D-3"})) {
		t.Error("only a name is marked")
	}

	var marked int
	for i := range 40 {
		if sc.Examine(sess.Asset(t, &oamdns.FQDN{Name: fmt.Sprintf("candidate%d-example.org", i)})) {
			marked++
		}
	}
	if marked != config.DefaultExamineCandidates {
		t.Errorf("%d candidates were examined, want the default limit of %d", marked,
			config.DefaultExamineCandidates)
	}
}

// Strong evidence found while a candidate is examined admits it: its
// standing is then the footprint's.
func TestAnExaminedCandidateCanBeAdmitted(t *testing.T) {
	sess := plugintest.NewSession(t)
	sc := sess.Scope().(*scope.Scope)

	apex := sess.Asset(t, &oamdns.FQDN{Name: "related-example.org"})
	if !sc.Examine(apex) {
		t.Fatal("the candidate is examined")
	}
	req := request(t, sess, "related-example.org", "shared-registrant-org")
	req.Evidence[0].Strength = et.StrengthStrong
	if d, _ := sc.Admit(req); d.Outcome != et.Admitted {
		t.Fatalf("admission = %+v", d)
	}
	if got := sc.StandingOf(apex); got != et.StandingAdmitted {
		t.Errorf("the candidate after its admission: %s", got)
	}
}

// A rejected candidate's examination ends: it and its registration stand
// as they did before. One taken back for review is examined again, and
// does not count toward the session's limit (options.examine) twice.
func TestAnExaminationEnds(t *testing.T) {
	sess := plugintest.NewSession(t)
	one := 1
	sess.Config().Examine = &config.ExamineSettings{Candidates: &one}
	sc := sess.Scope().(*scope.Scope)

	apex := sess.Asset(t, &oamdns.FQDN{Name: "related-example.org"})
	dr := sess.Asset(t, &oamreg.DomainRecord{Domain: "related-example.org", Name: "related-example.org", ID: "D-4"})
	if !sc.Examine(apex) {
		t.Fatal("the candidate is examined")
	}
	if got := sc.StandingOf(dr); got != et.StandingExamined {
		t.Fatalf("the candidate's registration: %s", got)
	}

	if !sc.Unexamine("www.related-example.org") {
		t.Fatal("the examination of the name's domain did not end")
	}
	if sc.Unexamine("related-example.org") {
		t.Error("an examination ends once")
	}
	for what, ent := range map[string]*dbt.Entity{"the candidate": apex, "its registration": dr} {
		if got := sc.StandingOf(ent); got != et.Unconsidered {
			t.Errorf("%s after the examination ended: %s", what, got)
		}
	}

	// the limit is one candidate: another is refused, the first is not
	if sc.Examine(sess.Asset(t, &oamdns.FQDN{Name: "other-example.net"})) {
		t.Error("a second candidate was examined past the configured limit")
	}
	if !sc.Examine(apex) {
		t.Error("a candidate taken back for review is examined again")
	}

	none := 0
	sess.Config().Examine = &config.ExamineSettings{Candidates: &none}
	if sc.Examine(sess.Asset(t, &oamdns.FQDN{Name: "third-example.org"})) {
		t.Error("a candidate was examined with the limit at none")
	}
}
