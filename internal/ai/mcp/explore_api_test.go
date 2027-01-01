// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/internal/ai"
	"github.com/owasp-amass/amass/v6/internal/explore"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/graphtest"
)

// A drawing link answers the explorer's requests while it lives, as JSON,
// starting from the asset it was drawn for.
func TestExploreRequests(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	links := &VizLinks{BaseURL: "http://127.0.0.1:18090", Now: func() time.Time { return now },
		Runner: ai.ToolRunner{Graph: graphtest.SampleGraph(),
			Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}}
	link, err := links.New("a", ViewFootprint)
	if err != nil {
		t.Fatal(err)
	}
	base := strings.TrimPrefix(link, links.BaseURL)

	get := func(path string) (int, map[string]any) {
		t.Helper()
		rec := httptest.NewRecorder()
		links.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	if code, out := get(base + "/api/start"); code != http.StatusOK || out["id"] != "a" || out["type"] != "Organization" {
		t.Errorf("start = %d %v", code, out)
	}
	if code, out := get(base + "/api/neighbors?id=b&limit=10"); code != http.StatusOK || out["total"] != float64(2) {
		t.Errorf("neighbors = %d %v", code, out)
	}
	if code, out := get(base + "/api/summary"); code != http.StatusOK || out["total_assets"] != float64(3) ||
		!strings.Contains(fmt.Sprint(out["colors"]), "FQDN:green") {
		t.Errorf("summary = %d %v", code, out)
	}
	if code, out := get(base + "/api/asset?id=b"); code != http.StatusOK || out["asset"] == nil {
		t.Errorf("asset = %d %v", code, out)
	}
	if code, _ := get(base + "/api/owners?ids=a,b"); code != http.StatusOK {
		t.Errorf("owners = %d", code)
	}
	if code, out := get(base + "/api/neighbors?id=b&offset=x"); code != http.StatusBadRequest || out["error"] == nil {
		t.Errorf("a bad offset = %d %v", code, out)
	}
	if code, _ := get(base + "/api/elsewhere"); code != http.StatusNotFound {
		t.Errorf("an unknown request = %d", code)
	}
	if code, _ := get("/viz/not-a-link/api/summary"); code != http.StatusNotFound {
		t.Errorf("an unknown link = %d", code)
	}

	var page explore.NeighborPage
	rec := httptest.NewRecorder()
	links.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, base+"/api/neighbors?id=b&direction=out", nil))
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || page.Total != 1 || page.Nodes[0].ID != "c" {
		t.Errorf("outgoing page = %+v, %v", page, err)
	}

	now = now.Add(vizLinkTTL + time.Minute)
	if code, _ := get(base + "/api/summary"); code != http.StatusNotFound {
		t.Errorf("an expired link = %d", code)
	}
}

// searchable finds the assets whose key holds the text, whatever the field.
type searchable struct{ graphtest.FakeGraph }

func (s searchable) FindByAttribute(_ context.Context, assetType, _, value string, _ bool,
	_ int) ([]graph.Asset, bool, error) {
	var out []graph.Asset
	for _, a := range s.Assets {
		if a.Type == assetType && strings.Contains(strings.ToLower(a.Key), strings.ToLower(value)) {
			out = append(out, a)
		}
	}
	return out, false, nil
}

// The explorer page and its files are served from the link, and nothing
// else; an explorer link opens the explorer by default.
func TestExplorerPageServed(t *testing.T) {
	links := &VizLinks{BaseURL: "http://127.0.0.1:18090",
		Runner: ai.ToolRunner{Graph: graphtest.SampleGraph(),
			Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}}
	link, err := links.New("a", ViewExplore)
	if err != nil {
		t.Fatal(err)
	}
	base := strings.TrimPrefix(link, links.BaseURL)
	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		links.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec
	}

	page := get(base + "/graph")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), base+"/static/explorer.js") ||
		!strings.Contains(page.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Errorf("page = %d %q", page.Code, page.Header())
	}
	if js := get(base + "/static/explorer.js"); js.Code != http.StatusOK ||
		!strings.HasPrefix(js.Header().Get("Content-Type"), "text/javascript") {
		t.Errorf("script = %d %q", js.Code, js.Header().Get("Content-Type"))
	}
	for _, p := range []string{base + "/static/explorer.html", base + "/static/viz.go", "/viz/nope/static/explorer.js"} {
		if rec := get(p); rec.Code != http.StatusNotFound {
			t.Errorf("%s = %d", p, rec.Code)
		}
	}
	if rec := get(base + ".json"); rec.Code != http.StatusNotFound {
		t.Errorf("a link served a file: %d", rec.Code)
	}
	if rec := get(base + "?view=sideways"); rec.Code != http.StatusBadRequest {
		t.Errorf("an unknown view = %d", rec.Code)
	}
}

// The explorer starts at an asset given by its ID or found by its text, and
// lists the assets to choose from when the text names several.
func TestExploreStart(t *testing.T) {
	g := graphtest.SampleGraph()
	g.Assets["d"] = graph.Asset{ID: "d", Type: "FQDN", Key: "www.acme.example"}
	runner := ai.ToolRunner{Graph: searchable{g}, Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}
	ctx := context.Background()

	if n, c, err := findStart(ctx, runner, "b"); err != nil || n.ID != "b" || len(c) != 0 {
		t.Errorf("by ID = %+v %+v %v", n, c, err)
	}
	if n, c, err := findStart(ctx, runner, "www.acme"); err != nil || n.ID != "d" || len(c) != 0 {
		t.Errorf("by text = %+v %+v %v", n, c, err)
	}
	if n, c, err := findStart(ctx, runner, "acme.example"); err != nil || n.ID != "b" || len(c) != 0 {
		t.Errorf("a name that is the subject = %+v %+v %v; want the domain named so", n, c, err)
	}
	if _, c, err := findStart(ctx, runner, "acme.exa"); err != nil || len(c) != 2 || c[0].Type != "FQDN" {
		t.Errorf("several = %+v %v", c, err)
	}
	if _, _, err := findStart(ctx, runner, "nothing-here"); err == nil {
		t.Error("text no asset holds starts the explorer")
	}

	// an asset that is neither a domain nor an organization is drawn with
	// its neighbours
	d, err := drawNeighbors(ctx, runner, g.Assets["b"])
	if err != nil || len(d.nodes) != 3 || len(d.edges) != 2 || d.nodes[0].Label != "acme.example" || d.more != 0 {
		t.Errorf("neighbourhood = %+v, %v", d, err)
	}
}

// A link answers what an asset controls.
func TestExploreFootprintRequest(t *testing.T) {
	links := &VizLinks{BaseURL: "http://127.0.0.1:18090",
		Runner: ai.ToolRunner{Graph: graphtest.ServicesFixture(),
			Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}}
	link, err := links.New("owasp.org", ViewFootprint)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	links.ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
		strings.TrimPrefix(link, links.BaseURL)+"/api/footprint?id=owasp.org&limit=50", nil))
	var v explore.FootprintView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || rec.Code != http.StatusOK || v.Root.ID != "owasp.org" ||
		len(v.Nodes) == 0 {
		t.Errorf("footprint = %d %+v %v", rec.Code, v, err)
	}
}

// A link overlays the correlation of an asset's organization: its domains
// by ring, each with its stored asset when there is one.
func TestExploreCorrelationRequest(t *testing.T) {
	runner := ai.ToolRunner{Graph: namedGraph{graphtest.ServicesFixture()}, Limits: graph.DefaultLimits(),
		Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}
	links := &VizLinks{BaseURL: "http://127.0.0.1:18090", Runner: runner}
	link, err := links.New("owasp.org", ViewCorrelation)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	links.ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
		strings.TrimPrefix(link, links.BaseURL)+"/api/correlation?id=owasp.org", nil))
	var v correlationView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("correlation = %d %s %v", rec.Code, rec.Body, err)
	}
	if v.Org.Label != "OWASP Foundation" || v.Rings["in_scope"] != 1 {
		t.Errorf("correlation = %+v", v)
	}
	for _, d := range v.Domains {
		if d.Name == "owasp.org" && (d.ID == "" || d.Ring != "in_scope") {
			t.Errorf("own domain = %+v", d)
		}
	}

	rec = httptest.NewRecorder()
	links.ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
		strings.TrimPrefix(link, links.BaseURL)+"/api/correlation", nil))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("no ID = %d", rec.Code)
	}
}

// A link fills the window with where an asset's names are hosted: each
// asset in its layer with its hosting party, matched to the stored one.
func TestExploreInfrastructureRequest(t *testing.T) {
	runner := ai.ToolRunner{Graph: namedGraph{graphtest.ServicesFixture()}, Limits: graph.DefaultLimits(),
		Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}
	links := &VizLinks{BaseURL: "http://127.0.0.1:18090", Runner: runner}
	link, err := links.New("owasp.org", ViewInfrastructure)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	links.ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
		strings.TrimPrefix(link, links.BaseURL)+"/api/infrastructure?id=owasp.org", nil))
	var v infrastructureView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("infrastructure = %d %s %v", rec.Code, rec.Body, err)
	}
	if v.Root.ID != "owasp.org" || len(v.Nodes) == 0 || v.Nodes[0].Layer != "domain" || len(v.Layers) != 7 {
		t.Errorf("infrastructure = %+v", v)
	}
	ids := map[string]bool{}
	for _, n := range v.Nodes {
		// an asset is listed once, however many layers name it
		if ids[n.ID] {
			t.Errorf("%s is listed twice", n.ID)
		}
		ids[n.ID] = true
		// an organization is a stored one, never one made up from a name
		if n.Type == "Organization" && (!n.Stored || strings.HasPrefix(n.ID, "infra:")) {
			t.Errorf("%+v is not a stored organization", n)
		}
	}
	for _, e := range v.Edges {
		if !ids[e.From] || !ids[e.To] {
			t.Errorf("edge %+v joins an asset not listed", e)
		}
		// a stored relation is drawn by its own label; only a line of the
		// view's own is derived, and says what it stands for
		switch e.Label {
		case "node", "dns_record", "contains":
			if e.Derived {
				t.Errorf("the stored relation %+v is drawn as derived", e)
			}
		case "announces":
			// derived only when no network is stored between the two
			if e.Derived && e.Title == "" {
				t.Errorf("the derived %+v does not say what it stands for", e)
			}
		case "held_by", "owns":
			if !e.Derived || e.Title == "" {
				t.Errorf("the view's own line %+v is not marked derived with what it stands for", e)
			}
		default:
			t.Errorf("edge %+v has a label that is neither stored nor the view's own", e)
		}
	}
}

// What the explorer shows is written in each format the explorer exports,
// posted from the page's own origin only.
func TestExploreExport(t *testing.T) {
	links := &VizLinks{BaseURL: "http://127.0.0.1:18090",
		Runner: ai.ToolRunner{Graph: graphtest.SampleGraph(),
			Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}}
	link, err := links.New("a", ViewFootprint)
	if err != nil {
		t.Fatal(err)
	}
	path := strings.TrimPrefix(link, links.BaseURL) + "/api/export"
	post := func(body, origin string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		if origin != "" {
			req.Header.Set("Origin", origin)
			req.Host = "127.0.0.1:18090"
		}
		rec := httptest.NewRecorder()
		links.ServeHTTP(rec, req)
		return rec
	}
	window := `"nodes":[{"id":"a","type":"Organization","label":"Acme"},{"id":"b","type":"FQDN","label":"acme.example","party":"own"},
		{"id":"b","type":"FQDN","label":"twice"}],"edges":[{"from":"a","to":"b","label":"website"},{"from":"a","to":"z","label":"gone"}]}`
	for _, format := range []string{"json", "cyjs", "graphml", "dot", "gexf"} {
		rec := post(`{"format":"`+format+`",`+window, "")
		body := rec.Body.String()
		if rec.Code != http.StatusOK || !strings.Contains(body, "acme.example") || strings.Contains(body, "twice") ||
			strings.Contains(body, "gone") || !strings.Contains(rec.Header().Get("Content-Disposition"), "amass-explorer") {
			t.Errorf("%s = %d %q", format, rec.Code, body)
		}
	}
	if rec := post(`{"format":"exe",`+window, ""); rec.Code != http.StatusBadRequest {
		t.Errorf("an unknown format = %d", rec.Code)
	}
	if rec := post(`{"format":"dot",`+window, "https://elsewhere.example"); rec.Code != http.StatusForbidden {
		t.Errorf("a post from another origin = %d", rec.Code)
	}
	if rec := post(`{"format":"dot",`+window, "http://127.0.0.1:18090"); rec.Code != http.StatusOK {
		t.Errorf("a post from the page = %d", rec.Code)
	}
	req := httptest.NewRequest(http.MethodPost, strings.TrimPrefix(link, links.BaseURL)+"/api/summary", nil)
	rec := httptest.NewRecorder()
	links.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("a post of another request = %d", rec.Code)
	}
}
