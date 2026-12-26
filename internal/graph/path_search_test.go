// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

func TestPathSearchVariableLengthBeyondTen(t *testing.T) {
	g := graphtest.FakeGraph{Assets: map[string]graph.Asset{}, Links: []graph.Relation{}}
	catalog := graphtest.PlanCatalog{
		{SourceType: "FQDN", Label: "next", RelationType: "SimpleRelation", DestinationType: "Service"},
		{SourceType: "Service", Label: "next", RelationType: "SimpleRelation", DestinationType: "FQDN"},
	}
	for i := 0; i <= 15; i++ {
		id := fmt.Sprintf("n%02d", i)
		typ := "FQDN"
		if i%2 == 1 {
			typ = "Service"
		}

		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id}
		if i == 0 {
			continue
		}

		prev := fmt.Sprintf("n%02d", i-1)
		eid := fmt.Sprintf("e%02d", i)
		if i%2 == 1 {
			g.Links = append(g.Links, graph.Relation{ID: eid, FromID: prev, ToID: id, Label: "next", Type: "SimpleRelation"})
		} else {
			g.Links = append(g.Links, graph.Relation{ID: eid, FromID: id, ToID: prev, Label: "next", Type: "SimpleRelation"})
		}
	}

	result, err := graph.SearchPaths(context.Background(), g, catalog, graph.DefaultLimits(), graph.PathSearchRequest{
		StartID: "n00", TargetTypes: []string{"Service"}, MaxDepth: 15, MaxMatches: 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Truncated || !result.Exhausted || len(result.Matches) != 8 {
		t.Fatalf("unexpected search result: %+v", result)
	}

	depths := map[int]bool{}
	for _, path := range result.Matches {
		depths[len(path.Edges)] = true
	}
	for _, depth := range []int{1, 3, 5, 7, 9, 11, 13, 15} {
		if !depths[depth] {
			t.Errorf("missing result at depth %d", depth)
		}
	}
}

func TestPathSearchDiscoversIncomingPaths(t *testing.T) {
	result, err := graph.SearchPaths(context.Background(), graphtest.ExampleGraph(), graphtest.TestOAMCatalog, graph.DefaultLimits(),
		graph.PathSearchRequest{
			StartID: "fqdn-tech", TargetTypes: []string{"Organization"}, MaxDepth: 3,
		})
	if err != nil {
		t.Fatal(err)
	}
	if result.Truncated || len(result.Matches) != 2 {
		t.Fatalf("expected two organizations at distinct depths: %+v", result)
	}

	first, last := result.Matches[0], result.Matches[1]
	if len(first.Edges) != 2 || len(last.Edges) != 3 || last.Nodes[len(last.Nodes)-1].ID != "parent" {
		t.Fatalf("unexpected paths: %+v", result.Matches)
	}
}

func TestPathSearchDistinguishesTruncation(t *testing.T) {
	limits := graph.DefaultLimits()
	limits.MaxPerNode = 1
	result, err := graph.SearchPaths(context.Background(), graphtest.ExampleGraph(), graphtest.TestOAMCatalog, limits, graph.PathSearchRequest{
		StartID: "parent", TargetTypes: []string{"FQDN"}, MaxDepth: 3,
	})
	if err != nil || !result.Truncated || result.Exhausted {
		t.Fatalf("partial query falsely complete: %+v err=%v", result, err)
	}
}

func TestPathSearchRejectsUnknownTypes(t *testing.T) {
	_, err := graph.SearchPaths(context.Background(), graphtest.ExampleGraph(), graphtest.TestOAMCatalog, graph.DefaultLimits(),
		graph.PathSearchRequest{
			StartID: "fqdn-tech", TargetTypes: []string{"Imaginary"},
		})
	if err == nil {
		t.Fatal("unknown OAM asset type accepted")
	}
}
