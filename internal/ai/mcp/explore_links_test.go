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
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// Any link reads the relations that join what is drawn, however much that is.
func TestExploreLinks(t *testing.T) {
	links := &VizLinks{BaseURL: "http://127.0.0.1:18090",
		Runner: ai.ToolRunner{Graph: graphtest.SampleGraph(),
			Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}}
	link, err := links.New("a", ViewFootprint)
	if err != nil {
		t.Fatal(err)
	}
	post := func(method, contentType string, ids []string) (int, int) {
		body, _ := json.Marshal(map[string]any{"ids": ids, "new": []string{}})
		req := httptest.NewRequest(method, strings.TrimPrefix(link, links.BaseURL)+"/api/links",
			strings.NewReader(string(body)))
		req.Header.Set("Content-Type", contentType)
		rec := httptest.NewRecorder()
		links.ServeHTTP(rec, req)
		var out struct{ Edges []any }
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, len(out.Edges)
	}

	drawn := []string{"a", "b", "c"}
	for range 5000 {
		drawn = append(drawn, "00000000-0000-0000-0000-000000000000")
	}
	if code, n := post(http.MethodPost, "application/json", drawn); code != http.StatusOK || n != 2 {
		t.Errorf("a large drawing's relations = %d, %d of them", code, n)
	}
	if code, n := post(http.MethodPost, "application/json", []string{"a"}); code != http.StatusOK || n != 0 {
		t.Errorf("one asset's relations = %d, %d of them", code, n)
	}
	if code, _ := post(http.MethodPost, "application/json", append(drawn, drawn...)); code != http.StatusBadRequest {
		t.Errorf("more assets than are drawn = %d", code)
	}
	if code, _ := post(http.MethodPost, "text/plain", drawn); code == http.StatusOK {
		t.Error("a post that is not JSON was answered")
	}
	if code, _ := post(http.MethodGet, "application/json", drawn); code == http.StatusOK {
		t.Error("a request that is not posted was answered")
	}
}
