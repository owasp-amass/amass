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
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// A link plans the attack paths of a domain: every lens the rules read is
// run and reported, and the lists are never null.
func TestExploreAttackPathsRequest(t *testing.T) {
	runner := ai.ToolRunner{Graph: namedGraph{graphtest.ServicesFixture()}, Limits: graph.DefaultLimits(),
		Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}
	links := &VizLinks{BaseURL: "http://127.0.0.1:18090", Runner: runner}
	link, err := links.New("owasp.org", ViewExplore)
	if err != nil {
		t.Fatal(err)
	}
	get := func(request string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		links.ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
			strings.TrimPrefix(link, links.BaseURL)+"/api/"+request, nil))
		return rec
	}

	rec := get("attack_paths?id=owasp.org")
	var v struct {
		Subject struct {
			Label string `json:"label"`
		} `json:"subject"`
		Paths    []json.RawMessage `json:"paths"`
		Fixes    []json.RawMessage `json:"fixes"`
		Findings []json.RawMessage `json:"findings"`
		Steps    []json.RawMessage `json:"steps"`
		Lenses   []struct {
			Lens string `json:"lens"`
		} `json:"lenses"`
		States map[string]string `json:"states"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("attack paths = %d %s %v", rec.Code, rec.Body, err)
	}
	if v.Subject.Label != "owasp.org" || v.Paths == nil || v.Fixes == nil || v.Findings == nil || v.Steps == nil ||
		len(v.States) == 0 {
		t.Errorf("attack paths = %s", rec.Body)
	}
	if len(v.Lenses) != 13 {
		t.Errorf("lenses = %+v, want the thirteen the planner reads", v.Lenses)
	}
	if rec := get("attack_paths"); rec.Code != http.StatusBadRequest {
		t.Errorf("no ID = %d", rec.Code)
	}
}
