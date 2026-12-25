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

	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v5/internal/review"
	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// An operator's link relates any two organizations: it reads the answers
// they can have, asks before it writes, and the organization's details then
// give the other. A question that waits about it is given too.
func TestExploreRelatesOrganizations(t *testing.T) {
	repo, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "relate.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	ids := map[string]string{}
	for _, n := range []string{"Utica University", "Campus Library", "Utica Foundation"} {
		e, err := repo.CreateAsset(t.Context(), &oamorg.Organization{ID: "id-" + n, Name: n})
		if err != nil {
			t.Fatal(err)
		}
		ids[n] = e.ID
	}
	uni, library := ids["Utica University"], ids["Campus Library"]
	j := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	if _, err := j.SubmitDuplicates([]review.DuplicateProposal{{ID: "dup-a", Survivor: "Utica University", SurvivorID: uni,
		Duplicate: "Utica Foundation", DuplicateID: ids["Utica Foundation"], Score: 0.4, Decision: "review"}}); err != nil {
		t.Fatal(err)
	}
	g := oamrepo.Adapter{Repo: repo}
	links := &VizLinks{BaseURL: "http://127.0.0.1:18090", Journal: j, Operator: &Operator{Journal: j, Graph: g},
		Runner: ai.ToolRunner{Graph: g, Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}}
	link, err := links.newLink(uni, ViewExplore, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	ask := func(method, request, body string, out any) int {
		t.Helper()
		req := httptest.NewRequest(method, strings.TrimPrefix(link, links.BaseURL)+"/api/"+request, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		links.ServeHTTP(rec, req)
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("%s = %d %s", request, rec.Code, rec.Body)
		}
		return rec.Code
	}

	var a assetAnswer
	if ask(http.MethodGet, "asset?id="+uni, "", &a); len(a.Asked) != 1 || a.Asked[0].Label != "Utica Foundation" ||
		a.Asked[0].Proposal != "dup-a" || a.Organizations == nil || len(a.Organizations.Groups) != 0 {
		t.Errorf("before: %+v %+v", a.Asked, a.Organizations)
	}

	pair := review.OrgPairID(library, uni)
	var d proposalDetail
	if code := ask(http.MethodGet, "proposal?id="+pair, "", &d); code != http.StatusOK || d.Plain == nil ||
		len(d.Plain.Answers) != 6 || len(d.Assets) != 2 {
		t.Errorf("the question = %d %+v", code, d)
	}
	var c decisionConfirm
	if code := ask(http.MethodGet, "confirm?decision=approve&as=part&id="+pair, "", &c); code != http.StatusOK || !c.Writes ||
		!strings.Contains(c.Message, "org_unit") || !strings.Contains(c.Message, "How does Campus Library relate") {
		t.Errorf("confirm = %d %+v", code, c)
	}
	var e map[string]string
	if code := ask(http.MethodGet, "confirm?decision=approve&id="+pair, "", &e); code != http.StatusBadRequest {
		t.Errorf("confirmed with no answer: %d", code)
	}
	var done decideAnswer
	ask(http.MethodPost, "decide", `{"decisions":[{"id":"`+pair+`","decision":"approve","as":"part"}]}`, &done)
	if len(done.Results) != 1 || !done.Results[0].OK || len(done.Changed) != 2 {
		t.Errorf("decided = %+v", done)
	}
	a = assetAnswer{}
	ask(http.MethodGet, "asset?id="+library, "", &a)
	if g := a.Organizations.Groups; len(g) != 1 || g[0].Fit != "part" || g[0].Organizations[0].ID != uni {
		t.Errorf("after: %+v", g)
	}
}
