// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// A link overlays the proposals awaiting a decision, each with the assets it
// is about, and shows one in full as the user is shown it to decide.
func TestExploreProposalsRequest(t *testing.T) {
	j := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	if _, err := j.SubmitDuplicates([]review.DuplicateProposal{
		{ID: "dup-a", Survivor: "acme", SurvivorID: "a", Duplicate: "acme.example", DuplicateID: "b",
			Score: 0.6, Decision: "propose"},
		{ID: "dup-b", Survivor: "acme", SurvivorID: "a", Duplicate: "svc", DuplicateID: "c",
			Score: 0.6, Decision: "propose"},
	}); err != nil {
		t.Fatal(err)
	}
	links := &VizLinks{BaseURL: "http://127.0.0.1:18090", Journal: j,
		Runner: ai.ToolRunner{Graph: graphtest.SampleGraph(),
			Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}}
	link, err := links.New("a", ViewExplore)
	if err != nil {
		t.Fatal(err)
	}
	get := func(request string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		links.ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
			strings.TrimPrefix(link, links.BaseURL)+"/api/"+request, nil))
		return rec
	}

	rec := get("proposals")
	var v proposalsView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("proposals = %d %s %v", rec.Code, rec.Body, err)
	}
	if v.Total != 2 || len(v.Proposals) != 2 || v.Kinds["org_fit"] != 2 || len(v.Proposals[0].Assets) != 2 ||
		v.Proposals[0].Assets[0].ID != "a" {
		t.Errorf("proposals = %+v", v)
	}
	// a merge is about the organization that would be joined to another
	if v.Proposals[0].ID != "dup-a" || v.Proposals[0].About != "b" {
		t.Errorf("%s is about %q", v.Proposals[0].ID, v.Proposals[0].About)
	}
	// each says why it is placed where it is
	if !strings.HasPrefix(v.Proposals[0].Reason, "Best decided first: it settles which record") {
		t.Errorf("reason = %q", v.Proposals[0].Reason)
	}

	rec = get("proposal?id=dup-a")
	var d proposalDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("proposal = %d %s %v", rec.Code, rec.Body, err)
	}
	if d.Status != review.ProposalPending || d.Text == "" || d.Plain == nil || d.Plain.Approve == "" ||
		d.Plain.Reject == "" {
		t.Errorf("proposal = %+v", d)
	}
	if rec := get("proposal?id=dup-missing"); rec.Code != http.StatusBadRequest {
		t.Errorf("a missing proposal = %d", rec.Code)
	}
	if rec := get("proposal"); rec.Code != http.StatusBadRequest {
		t.Errorf("no ID = %d", rec.Code)
	}

	links.Journal = nil
	if rec := get("proposals"); rec.Code != http.StatusBadRequest {
		t.Errorf("no journal = %d", rec.Code)
	}
}

// A scope expansion knows its asset by name alone: it is looked up, and
// joins the organization among the proposal's assets. One that is not
// stored leaves the organization.
func TestScopeProposalIsAboutTheAssetAskedFor(t *testing.T) {
	f := newWebFixture(t)
	g := namedGraph{graphtest.ServicesFixture()}
	f.links.Runner.Graph = g
	domain, err := resolveSubject(t.Context(), g, "owasp.org")
	if err != nil {
		t.Fatal(err)
	}
	for id, name := range map[string]string{"hdom-1": "owasp.org", "hdom-2": "missing.example"} {
		if err := f.op.Journal.RecordScopeExpansion(review.ScopeExpansion{ID: id, OrgID: "nginx", Org: "acme",
			Asset: name, Confidence: 60, Signals: []string{"same registrant"},
			Status: review.ProposalPending}); err != nil {
			t.Fatal(err)
		}
	}
	var v proposalsView
	if code := f.get(f.link(true)+"/api/proposals", &v); code != http.StatusOK || len(v.Proposals) != 2 {
		t.Fatalf("proposals = %d %+v", code, v)
	}
	// its explanation tells what is known about the asset, not about the
	// organization it is asked for
	var d proposalDetail
	if code := f.get(f.link(true)+"/api/proposal?id=hdom-1", &d); code != http.StatusOK || d.Plain == nil ||
		len(d.Assets) != 1 || d.Assets[0].ID != domain.ID || len(d.Assets[0].Linked) == 0 {
		t.Errorf("detail = %d %+v", code, d)
	}
	d = proposalDetail{}
	if code := f.get(f.link(true)+"/api/proposal?id=hdom-2", &d); code != http.StatusOK || d.Plain == nil ||
		len(d.Assets) != 0 {
		t.Errorf("detail of one not stored = %d %+v", code, d)
	}
	for _, p := range v.Proposals {
		want, assets := domain.ID, 2
		if p.ID == "hdom-2" {
			want, assets = "nginx", 1
		}
		if p.About != want || len(p.Assets) != assets {
			t.Errorf("%s is about %q, with %d assets", p.ID, p.About, len(p.Assets))
		}
	}
}

// Proposals of one organization on the same evidence are given as one
// question, and explained as one.
func TestProposalsGivenTogether(t *testing.T) {
	f := newWebFixture(t)
	for i, asset := range []string{"198.51.100.0/24", "203.0.113.0/24"} {
		if err := f.op.Journal.RecordScopeExpansion(review.ScopeExpansion{ID: fmt.Sprintf("hdom-%d", i+1), OrgID: "a",
			Org: "acme", AssetType: "Netblock", Asset: asset, Confidence: 50, Signals: []string{"same maintainer"},
			SignalIDs: []string{"shared-irr-maintainer"}, Status: review.ProposalPending}); err != nil {
			t.Fatal(err)
		}
	}
	link := f.link(true)
	var v proposalsView
	if code := f.get(link+"/api/proposals", &v); code != http.StatusOK || len(v.Proposals) != 2 || len(v.Together) != 1 ||
		len(v.Together[0].IDs) != 2 || !strings.HasPrefix(v.Together[0].Question, "Are these 2 networks part of ") {
		t.Fatalf("proposals = %d %+v", code, v)
	}
	var d proposalDetail
	if code := f.get(link+"/api/proposals_alike?ids="+strings.Join(v.Together[0].IDs, ","), &d); code != http.StatusOK ||
		d.Plain == nil || !strings.Contains(d.Plain.Means, "each of these 2 networks") {
		t.Errorf("detail = %d %+v", code, d)
	}
	if code := f.get(link+"/api/proposals_alike?ids=hdom-1", &d); code != http.StatusBadRequest {
		t.Errorf("one alone = %d", code)
	}
}

// A question names a stored asset the way the database writes it.
func TestFoldInto(t *testing.T) {
	for _, c := range [][3]string{
		{"Add a.example to acme university's scope?", "Acme University", "Add a.example to Acme University's scope?"},
		{"Merge Acme into Other?", "Example", "Merge Acme into Other?"},
		{"Merge Acme into Other?", "", "Merge Acme into Other?"},
	} {
		if got := foldInto(c[0], c[1]); got != c[2] {
			t.Errorf("foldInto(%q, %q) = %q", c[0], c[1], got)
		}
	}
}
