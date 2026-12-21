// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// namedGraph adds name lookups to a fixture.
type namedGraph struct{ graphtest.VendorGraph }

func (g namedGraph) ResolveAsset(_ context.Context, s graph.AssetSelector, _ int) (graph.AssetResolution, error) {
	out := graph.AssetResolution{Query: s, Status: "not_found"}
	for _, a := range g.Assets {
		if a.Type == s.Type && a.Key == s.Value {
			out.Status = "found"
			out.Candidates = append(out.Candidates, graph.OrganizationCandidate{Asset: a})
		}
	}

	return out, nil
}

func TestVisualizeDrawsAndLinks(t *testing.T) {
	runner := ai.ToolRunner{Graph: namedGraph{graphtest.ServicesFixture()}, Limits: graph.DefaultLimits(),
		Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}
	svc := NewHTTPServer(runner, readerToken)
	var handler http.Handler
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	svc.Viz = &VizLinks{BaseURL: server.URL, Runner: runner}
	handler = svc.Handler()

	cs := connect(t, server.URL, readerToken, nil)
	text, isErr := call(t, cs, ToolVisualize, map[string]any{"subject": "OWASP.org"})
	if isErr {
		t.Fatal(text)
	}

	var out struct {
		Mermaid, MermaidDetail string
		Assets                 int
		URL                    string `json:"interactive_url"`
		Downloads              map[string]string
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	if out.Assets < 3 || !strings.HasPrefix(out.Mermaid, "flowchart LR") || !strings.HasPrefix(out.URL, server.URL) {
		t.Fatalf("visualize = %s", text)
	}

	// the link opens the explorer, its files and requests served by Amass
	if resp, err := http.Get(out.URL); err != nil || resp.StatusCode != 200 ||
		!strings.Contains(resp.Header.Get("Content-Security-Policy"), "script-src 'self'") {
		t.Errorf("explorer = %v %v", resp, err)
	}
	// the explorer opens on the view drawn, and the drawing is served as
	// files for other tools
	if !strings.Contains(out.URL, "#") || !strings.Contains(out.URL, "fill=footprint") {
		t.Errorf("the link does not open the footprint: %s", out.URL)
	}
	base, _, _ := strings.Cut(out.URL, "#")
	if out.Downloads["gexf"] != base+".gexf" || len(out.Downloads) != 5 {
		t.Errorf("downloads = %v", out.Downloads)
	}
	resp, err := http.Get(out.Downloads["gexf"])
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "owasp.org") {
		t.Errorf("%s = %d", out.Downloads["gexf"], resp.StatusCode)
	}
	for _, view := range []string{"2d", "3d"} {
		if resp, err := http.Get(base + "?view=" + view); err != nil || resp.StatusCode != 400 {
			t.Errorf("the retired %s page = %v %v", view, resp, err)
		}
	}
	if resp, err := http.Get(server.URL + vizLinkPrefix + "nope"); err != nil || resp.StatusCode != 404 {
		t.Errorf("an unknown link was served")
	}

	if text, isErr := call(t, cs, ToolVisualize, map[string]any{"subject": "missing.example"}); !isErr ||
		!strings.Contains(text, "not in the database") {
		t.Errorf("missing subject: %s", text)
	}
}

// The correlation view draws the domain's registrant organization with the
// domain in scope; its link opens the explorer with the related domains,
// and serves the drawing in each file format.
func TestVisualizeCorrelationAndFormats(t *testing.T) {
	runner := ai.ToolRunner{Graph: namedGraph{graphtest.ServicesFixture()}, Limits: graph.DefaultLimits(),
		Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}
	svc := NewHTTPServer(runner, readerToken)
	var handler http.Handler
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	svc.Viz = &VizLinks{BaseURL: server.URL, Runner: runner}
	handler = svc.Handler()
	cs := connect(t, server.URL, readerToken, nil)

	text, isErr := call(t, cs, ToolVisualize, map[string]any{"subject": "owasp.org", "view": "correlation"})
	if isErr {
		t.Fatal(text)
	}
	var out struct {
		Organization string         `json:"organization"`
		Rings        map[string]int `json:"rings"`
		Mermaid      string         `json:"mermaid"`
		Note         string         `json:"note"`
		Found        string         `json:"found"`
		URL          string         `json:"interactive_url"`
		Downloads    map[string]string
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	// with no other domain tied, the answer says so and where to look instead
	if out.Organization != "OWASP Foundation" || out.Rings["in_scope"] != 1 || out.Note == "" ||
		!strings.Contains(out.Found, "investigate family") ||
		!strings.Contains(out.Mermaid, `in_scope["in scope (1)"]`) || !strings.Contains(out.URL, "ov=domains") ||
		len(out.Downloads) != 5 {
		t.Fatalf("correlation = %s", text)
	}
	get := func(link string) (*http.Response, string) {
		t.Helper()
		resp, err := http.Get(link)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, string(body)
	}

	// the links serve what the call drew: no file below draws again, so
	// none needs the graph
	svc.Viz.Runner = ai.ToolRunner{}
	if resp, body := get(out.Downloads["graph_json"]); resp.StatusCode != 200 || !strings.Contains(body, `"in_scope"`) {
		t.Errorf("graph JSON = %d", resp.StatusCode)
	}
	for format, link := range out.Downloads {
		resp, body := get(link)
		if resp.StatusCode != 200 || !strings.Contains(body, "owasp.org") ||
			!strings.Contains(resp.Header.Get("Content-Disposition"), "attachment") {
			t.Errorf("%s = %d %q", format, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
	}
	base, _, _ := strings.Cut(out.URL, "#")
	if resp, _ := get(base + ".exe"); resp.StatusCode != 404 {
		t.Errorf("an unknown format was served: %d", resp.StatusCode)
	}
	if resp, _ := get(base + "?view=4d"); resp.StatusCode != 400 {
		t.Errorf("an unknown view was served: %d", resp.StatusCode)
	}

	if text, isErr := call(t, cs, ToolVisualize, map[string]any{"subject": "owasp.org", "view": "sideways"}); !isErr {
		t.Errorf("an unknown view was drawn: %s", text)
	}
}
