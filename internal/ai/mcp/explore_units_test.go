// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v6/internal/ai"
	"github.com/owasp-amass/amass/v6/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v6/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v6/internal/lens"
	"github.com/owasp-amass/amass/v6/internal/review"
	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// The explorer gives the organizations a unit can be a part of, for one
// proposal and for those of one site together, names the one chosen in its
// question, and records the unit there.
func TestExplorePlacesUnits(t *testing.T) {
	repo, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "units.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	e, err := repo.CreateAsset(t.Context(), &oamorg.Organization{ID: "utica", Name: "Utica University"})
	if err != nil {
		t.Fatal(err)
	}
	g := oamrepo.Adapter{Repo: repo}
	top, err := g.GetAsset(t.Context(), e.ID)
	if err != nil {
		t.Fatal(err)
	}
	j := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	under := &lens.UnitParent{Key: lens.UnitKey(top, "Campus Libraries"), Name: "Campus Libraries", Why: "the title"}
	report := lens.RelationReport{Kind: lens.DocumentRelationKind}
	for _, n := range []string{"Access Services", "Shipping"} {
		report.Candidates = append(report.Candidates, lens.RelationCandidate{FromID: top.ID, From: "Utica University",
			Label: "org_unit", To: n, Confidence: 40, Under: under, Site: "library.acme.example",
			NewTo: &lens.NewAsset{Type: "Organization", Key: lens.UnitKey(under.Asset(), n), Name: n}})
	}
	added, err := j.SubmitRelations(review.RelationProposals(report))
	if err != nil || len(added) != 2 {
		t.Fatalf("submitted %d, %v", len(added), err)
	}

	links := &VizLinks{BaseURL: "http://127.0.0.1:18090", Journal: j, Operator: &Operator{Journal: j, Graph: g},
		Runner: ai.ToolRunner{Graph: g, Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}}
	link, err := links.newLink(top.ID, ViewExplore, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	ask := func(method, request, body string, out any) {
		t.Helper()
		req := httptest.NewRequest(method, strings.TrimPrefix(link, links.BaseURL)+"/api/"+request, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		links.ServeHTTP(rec, req)
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%s = %d %s", request, rec.Code, rec.Body)
		}
	}

	var all proposalsView
	ask(http.MethodGet, "proposals", "", &all)
	if len(all.Together) != 1 || all.Together[0].Question != "Are these 2 units parts of Campus Libraries?" ||
		all.Proposals[0].NewUnit == "" {
		t.Errorf("listed %+v, together %+v", all.Proposals, all.Together)
	}
	for _, request := range []string{"proposal?id=" + added[0].ID, "proposals_alike?ids=" + added[0].ID + "," + added[1].ID} {
		var d proposalDetail
		if ask(http.MethodGet, request, "", &d); len(d.Parents) != 2 || d.Parents[0].Under != top.ID || !d.Parents[1].Best ||
			d.Parents[1].Under != "new:Campus Libraries" {
			t.Errorf("%s gives the parents %+v", request, d.Parents)
		}
	}
	var c decisionConfirm
	ask(http.MethodGet, "confirm?decision=approve&id="+added[0].ID+"&under="+top.ID, "", &c)
	if !strings.Contains(c.Message, "under Utica University") {
		t.Errorf("the question is %q", c.Message)
	}

	var done decideAnswer
	ask(http.MethodPost, "decide", `{"decisions":[{"id":"`+added[0].ID+`","decision":"approve","under":"new:Campus Libraries"},`+
		`{"id":"`+added[1].ID+`","decision":"approve","under":"new:Campus Libraries"}]}`, &done)
	if len(done.Results) != 2 || !done.Results[0].OK || !done.Results[1].OK {
		t.Fatalf("decided %+v", done)
	}
	below, err := lens.OrganizationsBelow(t.Context(), g, top)
	if err != nil || len(below) != 4 || below[2].ParentID != below[1].Organization.ID ||
		below[3].ParentID != below[1].Organization.ID {
		t.Errorf("recorded %+v, %v", below, err)
	}
}
