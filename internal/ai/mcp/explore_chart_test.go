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
	"github.com/owasp-amass/amass/v5/internal/chart"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// A link gives the explorer the charts it offers and the numbers of one,
// the same the chart tool draws.
func TestExploreChartRequest(t *testing.T) {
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

	var kinds []chartKindView
	if rec := get("chart_kinds"); json.Unmarshal(rec.Body.Bytes(), &kinds) != nil || len(kinds) != len(chart.Kinds) {
		t.Fatalf("chart kinds = %s", rec.Body)
	}

	rec := get("chart?id=owasp.org&kind=ports")
	var v chartView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("chart = %d %s %v", rec.Code, rec.Body, err)
	}
	if v.Kind != "ports" || v.Subject.Label != "owasp.org" || len(v.Labels) == 0 || len(v.Series) != 1 ||
		len(v.Series[0].Values) != len(v.Labels) {
		t.Errorf("chart = %s", rec.Body)
	}
	for _, bad := range []string{"chart?kind=ports", "chart?id=owasp.org&kind=pie"} {
		if rec := get(bad); rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d %s", bad, rec.Code, rec.Body)
		}
	}
}
