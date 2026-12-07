// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"path/filepath"
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
	oamcon "github.com/owasp-amass/open-asset-model/contact"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
)

// A candidate a model rejected is not left for review again by a later
// pass that finds it on the same signals: the rejection stands, and a
// person can still approve it.
func TestModelRejectionStandsInLaterPasses(t *testing.T) {
	sess := plugintest.NewSession(t)
	transforms(sess)
	h := NewHorizontals().(*horizPlugin)
	path := filepath.Join(t.TempDir(), "review.jsonl")
	h.lookup = func(k string) (string, bool) {
		if k == "AMASS_REVIEW_JOURNAL" {
			return path, true
		}
		return "", false
	}
	j := h.journalFor(sess)
	if j == nil {
		t.Fatal("no review journal")
	}

	// acme.net: its registration alone names the organization, one party's
	// word, so it would wait for review
	org := sess.Asset(t, &oamorg.Organization{ID: "org-1", Name: "Acme Corporation"})
	cr := sess.Asset(t, &oamcon.ContactRecord{DiscoveredAt: "https://rdap.example/domain/acme.net"})
	sess.Edge(t, cr, link("organization"), org)
	dr := sess.Asset(t, &oamreg.DomainRecord{Domain: "acme.net", Name: "acme.net", ID: "D-acme.net"})
	sess.Edge(t, dr, link("registrant_contact"), cr)
	sess.Asset(t, &oamdns.FQDN{Name: "acme.net"})

	id := review.ScopeExpansionID(org.ID, "", "acme.net")
	if err := j.RecordScopeExpansion(review.ScopeExpansion{OrgID: org.ID, Org: "Acme Corporation",
		AssetType: review.DefaultScopeAssetType, Asset: "acme.net", Confidence: 50,
		SignalIDs: []string{lens.SigRegistrantOrg}, Status: review.ProposalRejected,
		Reviewer: review.DeciderReviewer("model example/decider"), DecidedConfidence: 90}); err != nil {
		t.Fatal(err)
	}

	h.expandRelatedDomains(&et.Event{Session: sess, Entity: org}, org)

	latest := func() review.ScopeExpansion {
		all, err := j.ScopeExpansions()
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range all {
			if e.ID == id {
				return e
			}
		}
		t.Fatal("the expansion is gone")
		return review.ScopeExpansion{}
	}
	if e := latest(); e.Status != review.ProposalRejected || !review.IsAIReviewer(e.Reviewer) {
		t.Errorf("a later pass replaced the model's rejection: %+v", e)
	}
	if inScope(sess, "acme.net") {
		t.Error("a rejected candidate was added")
	}
}
