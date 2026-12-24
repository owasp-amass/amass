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
)

// The explorer decides a proposal only for a link drawn through the
// operator's connection, asks the approval page's question first, and takes
// a decision posted as JSON from its own origin.
func TestExploreDecidesProposals(t *testing.T) {
	j := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	if _, err := j.SubmitDuplicates([]review.DuplicateProposal{
		{ID: "dup-a", Survivor: "acme", SurvivorID: "a", Duplicate: "acme.example", DuplicateID: "b",
			Score: 0.6, Decision: "propose"},
	}); err != nil {
		t.Fatal(err)
	}
	repo, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "decide.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repo.Close() })

	links := &VizLinks{BaseURL: "http://127.0.0.1:18090", Journal: j,
		Runner: ai.ToolRunner{Graph: graphtest.SampleGraph(),
			Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}}
	readOnly, err := links.New("a", ViewExplore)
	if err != nil {
		t.Fatal(err)
	}
	operator, err := links.newLink("a", ViewExplore, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	get := func(link, request string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		links.ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
			strings.TrimPrefix(link, links.BaseURL)+"/api/"+request, nil))
		return rec
	}
	post := func(link, ctype, origin, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, strings.TrimPrefix(link, links.BaseURL)+"/api/decide",
			strings.NewReader(body))
		req.Host = "127.0.0.1:18090"
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		links.ServeHTTP(rec, req)
		return rec
	}
	access := func(link string) reviewAccess {
		var a reviewAccess
		if rec := get(link, "review"); rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &a) != nil {
			t.Fatalf("review = %d %s", rec.Code, rec.Body)
		}
		return a
	}
	reject := `{"decisions":[{"id":"dup-a","decision":"reject"}]}`

	// without operator mode, no link decides
	if a := access(operator); a.CanDecide || a.Reason == "" {
		t.Errorf("no operator: %+v", a)
	}
	if rec := post(operator, "application/json", "http://127.0.0.1:18090", reject); rec.Code != http.StatusForbidden {
		t.Errorf("no operator: decide = %d %s", rec.Code, rec.Body)
	}

	links.Operator = &Operator{Journal: j, Graph: oamrepo.Adapter{Repo: repo}}
	if a := access(readOnly); a.CanDecide || !strings.Contains(a.Reason, "read-only") {
		t.Errorf("a read-only link: %+v", a)
	}
	if rec := post(readOnly, "application/json", "", reject); rec.Code != http.StatusForbidden {
		t.Errorf("a read-only link decided: %d %s", rec.Code, rec.Body)
	}
	if a := access(operator); !a.CanDecide {
		t.Errorf("an operator link: %+v", a)
	}

	// the question is the approval page's
	var c decisionConfirm
	rec := get(operator, "confirm?id=dup-a&decision=approve")
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &c) != nil {
		t.Fatalf("confirm = %d %s", rec.Code, rec.Body)
	}
	if !c.Writes || !strings.HasPrefix(c.Message, "Approve proposal dup-a? This changes the Asset Database.") {
		t.Errorf("confirm = %+v", c)
	}
	if rec := get(operator, "confirm?id=dup-a&decision=retract"); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "Take back proposal dup-a? This changes the Asset Database.") {
		t.Errorf("the question of a retraction = %d %s", rec.Code, rec.Body)
	}
	if rec := get(operator, "confirm?id=dup-a&decision=burn"); rec.Code != http.StatusBadRequest {
		t.Errorf("an unknown decision = %d", rec.Code)
	}
	if rec := get(operator, "confirm?id=nk-x&decision=approve"); rec.Code != http.StatusBadRequest {
		t.Errorf("a name approved without as = %d", rec.Code)
	}

	// only JSON from this origin decides
	if rec := post(operator, "application/x-www-form-urlencoded", "", reject); rec.Code !=
		http.StatusUnsupportedMediaType {
		t.Errorf("a form = %d", rec.Code)
	}
	if rec := post(operator, "application/json", "http://evil.example", reject); rec.Code != http.StatusForbidden {
		t.Errorf("another origin = %d", rec.Code)
	}
	if rec := get(operator, "decide"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("a GET decide = %d", rec.Code)
	}
	if rec := post(operator, "application/json", "", `{"decisions":[]}`); rec.Code != http.StatusBadRequest {
		t.Errorf("no decisions = %d", rec.Code)
	}

	rec = post(operator, "application/json", "http://127.0.0.1:18090",
		`{"decisions":[{"id":"dup-a","decision":"reject"},{"id":"dup-a","decision":"retract"}]}`)
	var out decideAnswer
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil || len(out.Results) != 2 {
		t.Fatalf("decide = %d %s", rec.Code, rec.Body)
	}
	if !out.Results[0].OK || out.Results[1].OK || out.Results[1].Error == "" {
		t.Errorf("results = %+v", out.Results)
	}
	// what the decision was about, for the explorer to draw again
	if len(out.Decided) != 1 || out.Decided[0] != "dup-a" || len(out.Changed)+len(out.Gone) != 2 {
		t.Errorf("answer = %+v", out)
	}
	var v proposalsView
	if rec := get(operator, "proposals"); json.Unmarshal(rec.Body.Bytes(), &v) != nil || v.Total != 0 {
		t.Errorf("the rejected proposal still awaits a decision: %s", rec.Body)
	}

	// the name classifier: its status, training refused without enough
	// decisions, and deciding only when the configuration lets it
	if a := access(operator); a.Names == nil || a.Names.Model != "" || a.Names.Needed != ai.NameKindKind.MinExamples ||
		a.Names.Applies {
		t.Errorf("names = %+v", a.Names)
	}
	postTo := func(request string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, strings.TrimPrefix(operator, links.BaseURL)+"/api/"+request,
			strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		links.ServeHTTP(rec, req)
		return rec
	}
	if rec := postTo("train"); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "needed") {
		t.Errorf("train with no decisions = %d %s", rec.Code, rec.Body)
	}
	if rec := postTo("classify_names"); rec.Code != http.StatusForbidden {
		t.Errorf("the classifier decided without classifier_applies: %d %s", rec.Code, rec.Body)
	}
	links.Operator.ClassifierApplies = true
	var none decideAnswer
	if rec := postTo("classify_names"); rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &none) != nil ||
		len(none.Results) != 0 {
		t.Errorf("no classifier: %d %s", rec.Code, rec.Body)
	}
}
