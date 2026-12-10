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
	"time"

	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/explore"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// A drawing link answers the explorer's requests while it lives, as JSON,
// starting from the asset it was drawn for.
func TestExploreRequests(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	links := &VizLinks{BaseURL: "http://127.0.0.1:18090", Now: func() time.Time { return now },
		Runner: ai.ToolRunner{Graph: graphtest.SampleGraph(),
			Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}}
	link, err := links.New("a", ViewFootprint, nil)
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
	if code, out := get(base + "/api/summary"); code != http.StatusOK || out["total_assets"] != float64(3) {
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
