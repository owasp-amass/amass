// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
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

// The infrastructure view draws where a domain's names are hosted, and its
// link opens a 3D page with the layers stacked, the subject on top.
func TestVisualizeInfrastructure(t *testing.T) {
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

	text, isErr := call(t, cs, ToolVisualize, map[string]any{"subject": "owasp.org", "view": "infrastructure"})
	if isErr {
		t.Fatal(text)
	}
	var out struct {
		View      string
		Subject   string
		Layers    map[string]int
		Mermaid   string
		URL       string `json:"interactive_url"`
		Downloads map[string]string
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	if out.View != "infrastructure" || out.Layers["domain"] != 1 || !strings.Contains(out.Mermaid, `root["owasp.org"]`) {
		t.Fatalf("infrastructure = %s", text)
	}

	// the graph JSON carries each asset's layer and hosting party
	resp, err := http.Get(out.Downloads["graph_json"])
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"layer": "domain"`) {
		t.Errorf("infrastructure graph JSON = %d", resp.StatusCode)
	}

	if text, isErr := call(t, cs, ToolVisualize, map[string]any{"subject": "owasp.org", "view": "sideways"}); !isErr ||
		!strings.Contains(text, "infrastructure") {
		t.Errorf("an unknown view: %s", text)
	}
}
