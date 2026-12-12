// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/attack"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// The plan_attack_paths tool plans the paths of a domain, says it is a plan
// only, and gives the explorer with the paths drawn.
func TestAttackPathsTool(t *testing.T) {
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

	text, isErr := call(t, cs, ToolAttackPaths, map[string]any{"subject": "owasp.org"})
	if isErr {
		t.Fatal(text)
	}
	var out struct {
		Subject string            `json:"subject"`
		Note    string            `json:"note"`
		URL     string            `json:"interactive_url"`
		Paths   []json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	if out.Subject != "owasp.org" || !strings.Contains(out.Note, "plan only") || out.Paths == nil ||
		!strings.Contains(out.URL, "ov=attack") {
		t.Errorf("plan_attack_paths = %s", text)
	}

	if text, isErr := call(t, cs, ToolAttackPaths, map[string]any{"subject": "owasp.org", "path": 99}); isErr ||
		!strings.Contains(text, "path is 1 to") {
		t.Errorf("a missing path: %s", text)
	}
	if text, isErr := call(t, cs, ToolAttackPaths, map[string]any{"subject": "missing.example"}); !isErr {
		t.Errorf("a missing subject: %s", text)
	}
}

// The answer lists the paths in brief, with a drawing of the top ones, or
// one path in full, and names the lenses it could not read.
func TestAttackToolAnswer(t *testing.T) {
	c, err := attack.Rules()
	if err != nil {
		t.Fatal(err)
	}
	findings := []attack.Finding{
		{Lens: "email", Kind: "no_dmarc", Targets: []attack.Target{{Type: "FQDN", Name: "acme.example"}}},
		{Lens: "contacts", Kind: "people", Count: 12},
	}
	steps, paths, fixes := attack.Chain(c, findings)
	r := attack.Report{Root: graph.Asset{ID: "d", Type: "FQDN", Content: map[string]any{"name": "acme.example"}},
		Steps: steps, Paths: paths, Fixes: fixes, Findings: findings, States: c.States, Outcomes: c.Outcomes,
		Lenses: []attack.LensRun{{Lens: "vulnerable", Error: "no data"}}}

	brief := attackToolAnswer(r, 0)
	list, _ := brief["paths"].([]attackPathView)
	if len(list) == 0 || list[0].Steps[0].Findings != nil || !strings.HasPrefix(brief["mermaid"].(string), "flowchart LR") ||
		brief["lenses_not_read"] == nil || brief["fixes_that_break_the_most"] == nil {
		t.Errorf("brief = %+v", brief)
	}
	full := attackToolAnswer(r, 1)
	if p, ok := full["path"].(attackPathView); !ok || p.Steps[0].Targets == nil {
		t.Errorf("full = %+v", full)
	}
}
