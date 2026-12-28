// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/voices"
	oamcon "github.com/owasp-amass/open-asset-model/contact"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
)

// A candidate's evidence carries each signal at its catalog strength with
// who asserts it: a contributed strong signal is supporting, a negative
// one stays negative, and one the catalog does not know names nobody.
func TestDomainEvidenceSaysWhoSpeaks(t *testing.T) {
	d := lens.HorizontalDomain{Domain: "acme.net",
		SignalIDs: []string{lens.SigNameServerOwn, lens.SigReverseDNSOwnNetwork, lens.SigOfficialWebsite,
			lens.SigLookalikeName, "no-such-signal"},
		ContributedSignals: []string{lens.SigOfficialWebsite}}
	want := []et.AdmissionEvidence{
		{Signal: lens.SigNameServerOwn, Strength: et.StrengthStrong, AssertedBy: voices.Candidate},
		{Signal: lens.SigReverseDNSOwnNetwork, Strength: et.StrengthSupporting, AssertedBy: voices.Subject},
		{Signal: lens.SigOfficialWebsite, Strength: et.StrengthSupporting, AssertedBy: voices.Public},
		{Signal: lens.SigLookalikeName, Strength: et.StrengthNegative, AssertedBy: voices.Candidate},
		{Signal: "no-such-signal", Strength: et.StrengthSupporting},
	}

	got := domainEvidence(d)
	if len(got) != len(want) {
		t.Fatalf("%d pieces of evidence, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		if g := got[i]; g.Signal != w.Signal || g.Strength != w.Strength || g.AssertedBy != w.AssertedBy {
			t.Errorf("evidence %d: %s %s by %q, want %s %s by %q", i, g.Signal, g.Strength, g.AssertedBy,
				w.Signal, w.Strength, w.AssertedBy)
		}
	}
}

// A name whose registration names an organization in scope has only its
// own word for it: the direct admission of associated names leaves it to
// the scored expansion, which weighs it with everything else.
func TestAnAssociatedNameIsHeldToTheRule(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	h := NewHorizontals().(*horizPlugin)
	acme := &oamorg.Organization{ID: "acme:1", Name: "acme"}
	sess.Scope().Add(acme)

	fqdn := sess.Asset(t, &oamdns.FQDN{Name: "acme-brand.io"})
	rec := sess.Asset(t, &oamreg.DomainRecord{Domain: "acme-brand.io"})
	cr := sess.Asset(t, &oamcon.ContactRecord{DiscoveredAt: "https://rdap.example/domain/acme-brand.io"})
	sess.Edge(t, fqdn, link("registration"), rec)
	sess.Edge(t, rec, link("registrant_contact"), cr)
	sess.Edge(t, cr, link("organization"), sess.Asset(t, acme))

	if assocs, err := sess.Scope().IsAssociated(&et.Association{Submission: fqdn}); err != nil || len(assocs) != 1 ||
		h.associationVoice(sess, assocs[0]) != voices.Candidate {
		t.Fatalf("the name's association: %+v, %v", assocs, err)
	}
	h.admitAssociated(&et.Event{Session: sess, Entity: fqdn})
	if inScope(sess, "acme-brand.io") {
		t.Error("a name was admitted on its registrant's word alone")
	}
	if got := sess.Scope().Standing(fqdn.Asset); got != et.StandingRejected {
		t.Errorf("the name's standing: %s, want it left for review", got)
	}
}
