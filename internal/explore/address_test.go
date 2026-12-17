// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package explore

import (
	"context"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// addressGraph has one organization tied to an address by its own
// headquarters relation, and another through a ContactRecord.
func addressGraph() graphtest.FakeGraph {
	g := graphtest.FakeGraph{Assets: map[string]graph.Asset{}}
	add := func(id, typ string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: content}
	}
	link := func(id, from, label, to string) {
		g.Links = append(g.Links, graph.Relation{ID: id, FromID: from, ToID: to, Label: label,
			Type: "SimpleRelation"})
	}
	add("addr1", "StreetAddress", map[string]any{"address": "100 Main St, Anytown, NY 13500, US"})
	add("org1", "Organization", map[string]any{"name": "Acme Example"})
	add("org2", "Organization", map[string]any{"name": "Example Partner"})
	add("cr1", "ContactRecord", map[string]any{"discovered_at": "https://www.acme.example/contact"})
	link("ehq", "org1", "hq_address", "addr1")
	link("ecraddr", "cr1", "street_address", "addr1")
	link("ecrorg", "cr1", "organization", "org2")
	return g
}

// Each organization is tied to the address by the stored relations of its
// tie, drawn as stored: no line of the view's own is needed.
func TestAddressDrawsTheStoredTies(t *testing.T) {
	f, err := Explorer{Graph: addressGraph()}.Address(context.Background(), "addr1")
	if err != nil {
		t.Fatal(err)
	}
	edges := map[string]Edge{}
	for _, e := range f.Edges {
		edges[e.ID] = e
	}
	for id, want := range map[string]Edge{
		"ehq":     {From: "org1", To: "addr1", Label: "hq_address"},
		"ecraddr": {From: "cr1", To: "addr1", Label: "street_address"},
		"ecrorg":  {From: "cr1", To: "org2", Label: "organization"},
	} {
		got, ok := edges[id]
		if !ok || got.From != want.From || got.To != want.To || got.Label != want.Label {
			t.Errorf("edge %s = %+v (drawn %v), want %+v", id, got, ok, want)
		}
	}
	nodes := map[string]bool{}
	for _, n := range f.Nodes {
		nodes[n.ID] = true
	}
	if !nodes["cr1"] || !nodes["org1"] || !nodes["org2"] {
		t.Errorf("nodes = %+v", f.Nodes)
	}
	if len(f.Listed) != 2 {
		t.Fatalf("listed = %+v", f.Listed)
	}
	for _, l := range f.Listed {
		if !l.Drawn {
			t.Errorf("the tie of %s is not drawn as stored: %+v", l.Org, l)
		}
	}
}
