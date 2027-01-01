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
	"time"

	"github.com/google/uuid"
	"github.com/owasp-amass/amass/v6/internal/ai"
	"github.com/owasp-amass/amass/v6/internal/collect"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v6/internal/lens"
	"github.com/owasp-amass/amass/v6/internal/review"
	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
)

// webFixture is an operator's server whose links serve the web interface.
type webFixture struct {
	*operatorFixture
	links *VizLinks
	t     *testing.T
}

func newWebFixture(t *testing.T) *webFixture {
	t.Helper()
	f := &webFixture{operatorFixture: newOperatorFixture(t), t: t}
	runner := ai.ToolRunner{Graph: graphtest.SampleGraph(),
		Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}
	f.links = &VizLinks{BaseURL: "http://127.0.0.1:18090", Runner: runner, Operator: f.op, Journal: f.op.Journal}
	// building the server of a connection gives its links that tier's tools
	_ = newSDKServer(runner, nil, ai.NewEvidenceStore(), nil, f.links, "", nil)
	_ = newSDKServer(runner, nil, ai.NewEvidenceStore(), f.op, f.links, "", nil)
	return f
}

func (f *webFixture) link(operator bool) string {
	f.t.Helper()
	link, err := f.links.newLink("", ViewExplore, nil, operator)
	if err != nil {
		f.t.Fatal(err)
	}
	return strings.TrimPrefix(link, f.links.BaseURL)
}

func (f *webFixture) get(path string, out any) int {
	f.t.Helper()
	rec := httptest.NewRecorder()
	f.links.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	if out != nil {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			f.t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body)
		}
	}
	return rec.Code
}

func (f *webFixture) tool(link, name string, args any, confirm string) (int, webToolAnswer, string) {
	f.t.Helper()
	body, _ := json.Marshal(map[string]any{"tool": name, "args": args, "confirm": confirm})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, link+"/api/tool", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	f.links.ServeHTTP(rec, req)
	var ans webToolAnswer
	_ = json.Unmarshal(rec.Body.Bytes(), &ans)
	return rec.Code, ans, rec.Body.String()
}

func (f *webFixture) started() int {
	f.engine.mu.Lock()
	defer f.engine.mu.Unlock()
	return len(f.engine.sessions)
}

// A page plans an enumeration, is asked the question starting it asks, and
// starts it only with the confirmation of that very question.
func TestWebStartsWhatWasConfirmed(t *testing.T) {
	f := newWebFixture(t)
	link := f.link(true)

	code, ans, body := f.tool(link, ToolPlanEnumeration, map[string]any{"target": "owasp.org", "mode": "active"}, "")
	var planned struct {
		Plan struct{ ID string }
	}
	if code != http.StatusOK || json.Unmarshal(ans.Result, &planned) != nil || planned.Plan.ID == "" {
		t.Fatalf("plan = %d %s", code, body)
	}
	args := map[string]any{"target": "owasp.org", "mode": "active", "plan_id": planned.Plan.ID}
	code, ans, body = f.tool(link, ToolStartEnumeration, args, "")
	if code != http.StatusOK || ans.Confirm == "" || ans.Result != nil ||
		!strings.Contains(ans.Question, "ACTIVE enumeration of domain owasp.org") {
		t.Fatalf("the question = %d %s", code, body)
	}
	// a confirmation of something else asks again
	if _, again, _ := f.tool(link, ToolStartEnumeration, args, strings.Repeat("0", 64)); again.Confirm != ans.Confirm {
		t.Errorf("a wrong confirmation was answered %+v", again)
	}
	if n := f.started(); n != 0 {
		t.Fatalf("%d sessions started before the confirmation", n)
	}

	code, done, body := f.tool(link, ToolStartEnumeration, args, ans.Confirm)
	if code != http.StatusOK || f.started() != 1 ||
		!strings.Contains(string(done.Result), "mcp:web (confirmed in the web interface)") {
		t.Fatalf("start = %d %s", code, body)
	}

	// the Dashboard shows it running, and its scope says what was named
	var now webDashboard
	if code := f.get(link+"/api/dashboard", &now); code != http.StatusOK || !now.Access.Operator ||
		len(now.Running) != 1 || len(now.Targets) != 1 || now.Targets[0].Target != "owasp.org" {
		t.Fatalf("now = %d %+v", code, now)
	}
	var scope webScope
	if code := f.get(link+"/api/run_scope?id="+now.Running[0].RunID, &scope); code != http.StatusOK ||
		len(scope.Entries) != 1 || !scope.Entries[0].Named || scope.Counts["Organization"] != 1 {
		t.Errorf("scope = %d %+v", code, scope)
	}

	if code, _, body := f.tool(link, ToolStopEnumeration, map[string]any{"run_id": now.Running[0].RunID}, ""); code !=
		http.StatusOK {
		t.Errorf("stop = %d %s", code, body)
	}
}

// What brought an entry into a run's scope is shown, with the proposal that
// can be taken back.
func TestWebScopeSaysWhyAnEntryIsInIt(t *testing.T) {
	f := newWebFixture(t)
	if err := f.op.Journal.RecordScopeExpansion(review.ScopeExpansion{ID: "hdom-1", OrgID: "a", Org: "acme",
		Asset: "owasp.org", Confidence: 70, DecidedConfidence: 96, Signals: []string{"same registrant"},
		Status: review.ProposalApplied, Reviewer: "amass-ai (model m)"}); err != nil {
		t.Fatal(err)
	}
	link := f.link(true)
	_, ans, _ := f.tool(link, ToolPlanEnumeration, map[string]any{"target": "acme.example"}, "")
	var planned struct {
		Plan struct{ ID string }
	}
	_ = json.Unmarshal(ans.Result, &planned)
	args := map[string]any{"target": "acme.example", "plan_id": planned.Plan.ID}
	_, ans, _ = f.tool(link, ToolStartEnumeration, args, "")
	if _, _, body := f.tool(link, ToolStartEnumeration, args, ans.Confirm); f.started() != 1 {
		t.Fatalf("start: %s", body)
	}
	var now webDashboard
	f.get(link+"/api/dashboard", &now)
	var scope webScope
	f.get(link+"/api/run_scope?id="+now.Running[0].RunID, &scope)
	if len(scope.Entries) != 1 || scope.Entries[0].Expansion != "hdom-1" || scope.Entries[0].Confidence != 96 ||
		scope.Entries[0].Org != "acme" || len(scope.Waiting) != 0 {
		t.Errorf("scope = %+v", scope)
	}

	// what the run asks a person waits beside it
	if err := f.op.Journal.RecordScopeExpansion(review.ScopeExpansion{ID: "hdom-2", OrgID: "a", Org: "acme",
		Asset: "example.net", Confidence: 60, Signals: []string{"same registrant"},
		Status: review.ProposalPending}); err != nil {
		t.Fatal(err)
	}
	f.get(link+"/api/run_scope?id="+now.Running[0].RunID, &scope)
	if len(scope.Waiting) != 1 || scope.Waiting[0].ID != "hdom-2" ||
		!strings.Contains(scope.Waiting[0].Question, "example.net") {
		t.Errorf("waiting = %v", scope.Waiting)
	}
}

// A read-only link starts, stops and lists nothing an operator would, and
// is told why; a tool that is not one of the pages' is not called at all.
func TestWebReadOnlyLinkOnlyReads(t *testing.T) {
	f := newWebFixture(t)
	link := f.link(false)

	for name := range webTools {
		if code, _, body := f.tool(link, name, map[string]any{}, ""); code != http.StatusForbidden ||
			!strings.Contains(body, "This link only reads") {
			t.Errorf("%s = %d %s", name, code, body)
		}
	}
	if code, _, _ := f.tool(f.link(true), ToolQueryStats, map[string]any{}, ""); code !=
		http.StatusNotFound {
		t.Errorf("a tool the pages do not use = %d", code)
	}
	var now webDashboard
	if f.get(link+"/api/dashboard", &now); now.Access.Operator || now.Access.Reason == "" || len(now.Running) != 0 {
		t.Errorf("now = %+v", now)
	}
	if code := f.get(link+"/api/run_scope?id="+uuid.NewString(), nil); code == http.StatusOK {
		t.Error("a read-only link was given a run's scope")
	}

	// a page elsewhere cannot post to it, nor a form
	for _, h := range []map[string]string{{"Origin": "http://evil.example", "Content-Type": "application/json"},
		{"Content-Type": "text/plain"}} {
		req := httptest.NewRequest(http.MethodPost, f.link(true)+"/api/tool", strings.NewReader(`{"tool":"list_watches"}`))
		req.Host = "127.0.0.1:18090"
		for k, v := range h {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		if f.links.ServeHTTP(rec, req); rec.Code < 400 {
			t.Errorf("%v = %d", h, rec.Code)
		}
	}
}

// A link serves the web interface, which holds its Graph page in a frame that
// only it may, and the graph begins at a stored asset when the link names none.
func TestWebLinkOpensDashboardAndGraph(t *testing.T) {
	f := newWebFixture(t)
	link := f.link(false)
	rec := httptest.NewRecorder()
	f.links.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, link, nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `data-base="`+link+`"`) ||
		!strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'self'") {
		t.Errorf("page = %d %s", rec.Code, rec.Body)
	}
	var start struct{ ID string }
	if code := f.get(link+"/api/start", &start); code != http.StatusOK || start.ID == "" {
		t.Errorf("start = %d %+v", code, start)
	}
	rec = httptest.NewRecorder()
	if f.links.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, link+"/graph/api/dashboard", nil)); rec.Code == http.StatusOK {
		t.Error("an address under /graph answered")
	}
}

// The name a user gives themselves is recorded with what they decide and
// approve, on one line, and can never read as the AI's.
func TestWebRecordsWhoDecided(t *testing.T) {
	for give, want := range map[string]string{" Pat\tExample ": "Pat Example", "": "", "amass-ai (model x)": "amass-ai model x",
		"a\nb: c": "a b c", strings.Repeat("é", 80): strings.Repeat("é", maxPersonName)} {
		if got := personAtPage(give); got != want {
			t.Errorf("personAtPage(%q) = %q, want %q", give, got, want)
		}
	}

	f := newWebFixture(t)
	if err := f.op.Journal.RecordScopeExpansion(review.ScopeExpansion{ID: "hdom-2", OrgID: "a", Org: "acme",
		Asset: "acme.example", Confidence: 50, Status: review.ProposalPending}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, f.link(true)+"/api/decide",
		strings.NewReader(`{"decisions":[{"id":"hdom-2","decision":"reject"}],"reviewer":"amass-ai"}`))
	req.Header.Set("Content-Type", "application/json")
	repo, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "who.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	f.op.Graph.Repo = repo
	rec := httptest.NewRecorder()
	f.links.ServeHTTP(rec, req)
	all, err := f.op.Journal.ScopeExpansions()
	if err != nil || len(all) != 1 {
		t.Fatalf("%d %s: %v", rec.Code, rec.Body, err)
	}
	if got := all[0]; got.Status != review.ProposalRejected ||
		got.Reviewer != "mcp:web:amass-ai (confirmed in the web interface)" || review.IsAIReviewer(got.Reviewer) {
		t.Errorf("recorded %s by %q", got.Status, got.Reviewer)
	}
}

// A run's changes are what it stored and what it did not see: not what was
// stored by a later run, or last seen by one.
func TestChangesOfOneRun(t *testing.T) {
	start := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	run := collect.Run{StartedAt: start, EndedAt: start.Add(time.Hour)}
	name := func(id, label string) graph.Asset {
		return graph.Asset{ID: id, Type: "FQDN", Key: label, Content: map[string]any{"name": label}}
	}
	c := changesOfRun(lens.ChangesReport{Root: name("0", "acme.example"), Owners: []string{"Acme"}, Footprint: 6,
		Truncated: true, Reason: "database read limit",
		All: []lens.Change{
			{Kind: lens.ChangeNewAssets, Key: "FQDN", Asset: name("2", "www.acme.example"), FirstStored: start.Add(time.Minute)},
			{Kind: lens.ChangeNewAssets, Key: "FQDN", Asset: name("1", "API.acme.example"), FirstStored: start.Add(2 * time.Minute)},
			{Kind: lens.ChangeNewAssets, Key: "FQDN", Asset: name("3", "later.acme.example"), FirstStored: start.Add(48 * time.Hour)},
			{Kind: lens.ChangeQuietAssets, Key: "FQDN", Asset: name("4", "old.acme.example"), LastSeen: start.Add(-24 * time.Hour)},
			{Kind: lens.ChangeQuietAssets, Key: "FQDN", Asset: name("5", "seen.acme.example"), LastSeen: start.Add(time.Minute)},
			{Kind: lens.ChangeNewRelations, Key: "dns", Asset: name("2", "www.acme.example"), To: name("6", "acme.example"),
				Label: "dns_record", FirstStored: start.Add(time.Minute)},
		},
		Answers: []lens.AnswerChange{{URL: "https://acme.example/", At: start.Add(48 * time.Hour)}}}, run)

	if c.Known != 3 || len(c.New) != 1 || c.New[0].Count != 2 || c.New[0].Items[0].Label != "API.acme.example" {
		t.Errorf("known %d, new %+v", c.Known, c.New)
	}
	if len(c.Gone) != 1 || c.Gone[0].Count != 1 || c.Gone[0].Items[0].ID != "4" || c.Gone[0].Items[0].LastSeen.IsZero() {
		t.Errorf("gone %+v", c.Gone)
	}
	if len(c.Relations) != 1 || c.Relations[0].Items[0].To.ID != "6" || len(c.GoneTies) != 0 || len(c.Answers) != 0 ||
		c.Partial == "" {
		t.Errorf("changes %+v", c)
	}
}

func TestWebRunChangesNeedsAnOperatorAndAFinishedRun(t *testing.T) {
	f := newWebFixture(t)
	for _, operator := range []bool{false, true} {
		if code := f.get(f.link(operator)+"/api/run_changes?id="+uuid.NewString(), nil); code == http.StatusOK {
			t.Errorf("operator %v: the changes of no run were given", operator)
		}
	}
}
