// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// addressToolGraph finds stored assets by an exact field, as the database
// does.
type addressToolGraph struct{ graphtest.FakeGraph }

func (g addressToolGraph) ResolveAsset(_ context.Context, s graph.AssetSelector, _ int) (graph.AssetResolution, error) {
	out := graph.AssetResolution{Query: s, Status: "not_found"}
	for _, a := range g.Assets {
		if a.Type == s.Type && graph.ContentString(a, s.Field) == s.Value {
			out.Status = "matched"
			out.Candidates = append(out.Candidates, graph.OrganizationCandidate{Asset: a})
		}
	}
	return out, nil
}

// a made-up address with an organization a collector listed at it
func addressToolFixture() addressToolGraph {
	g := graphtest.FakeGraph{Assets: map[string]graph.Asset{}, EvidenceByID: map[string][]graph.Evidence{}}
	g.Assets["loc1"] = graph.Asset{ID: "loc1", Type: "StreetAddress", Key: "loc1",
		Content: map[string]any{"address": "100 MAIN ST, ANYTOWN, NY 13500, US"}}
	g.Assets["org1"] = graph.Asset{ID: "org1", Type: "Organization", Key: "org1",
		Content: map[string]any{"name": "Acme Example"}}
	g.Assets["cr1"] = graph.Asset{ID: "cr1", Type: "ContactRecord", Key: "cr1"}
	g.Links = []graph.Relation{
		{ID: "s1", FromID: "cr1", ToID: "loc1", Label: "street_address"},
		{ID: "o1", FromID: "cr1", ToID: "org1", Label: "organization"},
	}
	g.EvidenceByID["s1"] = []graph.Evidence{{SubjectID: "s1", SourceID: "IRS-EO-BMF", Kind: "source"}}
	return addressToolGraph{g}
}

// The address tool finds an address written in any case and tells who is
// listed at it, and by whom.
func TestDescribeAddress(t *testing.T) {
	runner := ai.ToolRunner{Graph: addressToolFixture(), Limits: graph.DefaultLimits(),
		Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}
	svc := NewHTTPServer(runner, readerToken)
	server := httptest.NewServer(svc.Handler())
	defer server.Close()
	cs := connect(t, server.URL, readerToken, nil)

	text, isErr := call(t, cs, ToolDescribeAddress, map[string]any{"address": "100 main st,  anytown, ny 13500, us"})
	if isErr {
		t.Fatal(text)
	}
	var out struct {
		Address struct {
			Address string
			Total   int
			Orgs    []struct {
				Name    string
				Sources []string
			} `json:"organizations"`
		}
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	v := out.Address
	if v.Address != "100 MAIN ST, ANYTOWN, NY 13500, US" || v.Total != 1 || len(v.Orgs) != 1 ||
		v.Orgs[0].Name != "Acme Example" || strings.Join(v.Orgs[0].Sources, ",") != "IRS-EO-BMF" {
		t.Fatalf("describe_address = %s", text)
	}

	if text, isErr := call(t, cs, ToolDescribeAddress, map[string]any{"address": "1 Nowhere Rd"}); !isErr ||
		!strings.Contains(text, "not a stored street address") {
		t.Errorf("an address that is not stored: %s", text)
	}
}
