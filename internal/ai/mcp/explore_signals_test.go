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

// A link overlays each family of signals for an asset's organization, and
// explains every signal from the catalog.
func TestExploreSignalsRequest(t *testing.T) {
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

	for _, family := range []string{familyOwnership, familyDomains, familyNetworks} {
		rec := get("signals?id=owasp.org&family=" + family)
		var v signalView
		if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%s = %d %s %v", family, rec.Code, rec.Body, err)
		}
		if v.Family != family || v.Org.Label != "OWASP Foundation" || v.Decisions == nil || v.Findings == nil {
			t.Errorf("%s = %+v", family, v)
		}
		for _, f := range v.Findings {
			if f.Nodes == nil || f.Edges == nil {
				t.Errorf("%s finding %s has no witness lists", family, f.Name)
			}
			ids := map[string]bool{}
			for _, n := range f.Nodes {
				ids[n.ID] = true
			}
			for _, e := range f.Edges {
				if !ids[e.From] || !ids[e.To] {
					t.Errorf("%s witness %+v joins an asset not listed", family, e)
				}
			}
			if family == familyDomains && f.Name == "owasp.org" && (f.ID == "" || f.Decision != "in_scope" ||
				f.Tie == "" || f.TieHops == "") {
				t.Errorf("own domain = %+v", f)
			}
		}
	}

	if rec := get("signals?id=owasp.org&family=sideways"); rec.Code != http.StatusBadRequest {
		t.Errorf("an unknown family = %d", rec.Code)
	}
	if rec := get("signals?family=ownership"); rec.Code != http.StatusBadRequest {
		t.Errorf("no ID = %d", rec.Code)
	}

	rec := get("signal_catalog")
	var catalog map[string]signalDefinition
	if err := json.Unmarshal(rec.Body.Bytes(), &catalog); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("catalog = %d %v", rec.Code, err)
	}
	if s := catalog["shared-registrant-details"]; s.Family != familyOwnership || s.Rationale == "" || s.Finds == "" {
		t.Errorf("an ownership signal = %+v", s)
	}
	if s := catalog["official-website"]; s.Title == "" {
		t.Errorf("a horizontal signal = %+v", s)
	}
}

// A witness names each asset and relation once, and leaves out a relation
// it cannot place.
func TestWitnessOf(t *testing.T) {
	var f signalFinding
	ws := []graph.WitnessEdge{
		{EdgeID: "e1", Label: "registration", FromID: "d", FromType: "FQDN", From: "acme.example", ToID: "r",
			ToType: "DomainRecord", To: "acme.example"},
		{EdgeID: "e1", Label: "registration", FromID: "d", FromType: "FQDN", From: "acme.example", ToID: "r",
			ToType: "DomainRecord", To: "acme.example"},
		{EdgeID: "e2", Label: "registrant_contact", FromID: "r", FromType: "DomainRecord", From: "acme.example",
			ToID: "c", ToType: "ContactRecord", To: "contact"},
		{EdgeID: "", Label: "unplaced", FromID: "c", ToID: "x"},
	}
	ids := witnessOf(ws, &f)
	if strings.Join(ids, ",") != "e1,e2" || len(f.Edges) != 2 || len(f.Nodes) != 3 {
		t.Errorf("witness = %v %+v", ids, f)
	}
	if more := witnessOf(ws[:1], &f); len(more) != 1 || len(f.Edges) != 2 {
		t.Errorf("a second witness added the relation again: %+v", f)
	}
}
