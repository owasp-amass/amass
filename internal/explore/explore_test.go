// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package explore

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	oam "github.com/owasp-amass/open-asset-model"
)

// exploreGraph is an organization, its domain with many hosts, an address,
// a person and a phone number.
func exploreGraph() graphtest.FakeGraph {
	g := graphtest.FakeGraph{Assets: map[string]graph.Asset{}, EvidenceByID: map[string][]graph.Evidence{}}
	add := func(id, typ string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: content}
	}
	link := func(from, label, to string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: "SimpleRelation"})
	}
	add("acme", "Organization", map[string]any{"name": "Acme"})
	add("dom", "FQDN", map[string]any{"name": "acme.example"})
	add("ip", "IPAddress", map[string]any{"address": "192.0.2.10"})
	add("jane", "Person", map[string]any{"full_name": "Jane Doe"})
	add("tel", "Phone", map[string]any{"e164": "+15555550100"})
	link("acme", "website", "dom")
	link("dom", "a_record", "ip")
	link("jane", "phone", "tel")
	// the address's network is registered to the organization
	add("nb", "Netblock", map[string]any{"cidr": "192.0.2.0/24"})
	add("rec", "IPNetRecord", map[string]any{"cidr": "192.0.2.0/24"})
	add("cr", "ContactRecord", map[string]any{"discovered_at": "rdap"})
	link("nb", "contains", "ip")
	link("nb", "registration", "rec")
	link("rec", "registrant_contact", "cr")
	link("cr", "organization", "acme")
	for i := range 7 {
		id := fmt.Sprintf("h%d", i)
		add(id, "FQDN", map[string]any{"name": id + ".acme.example"})
		link("dom", "node", id)
	}
	g.EvidenceByID["dom"] = []graph.Evidence{{ID: "t1", SubjectID: "dom", Collector: "DNS", Kind: "source"},
		{ID: "t2", SubjectID: "dom", Collector: "DNS", Kind: "property"},
		{ID: "t3", SubjectID: "dom", SourceID: "RDAP", Kind: "source"}}
	return g
}

// counted is a graph whose database counts.
type counted struct{ graphtest.FakeGraph }

func (c counted) CountAssetsByType(context.Context) (map[string]int64, error) {
	out := map[string]int64{}
	for _, a := range c.Assets {
		out[a.Type]++
	}
	return out, nil
}

func (c counted) CountRelationsByLabel(context.Context) (map[string]int64, error) {
	out := map[string]int64{}
	for _, r := range c.Links {
		out[r.Label]++
	}
	return out, nil
}

// Every Open Asset Model type is counted, those with none too; the
// relations are counted when the database can.
func TestSummary(t *testing.T) {
	g := exploreGraph()
	ctx := context.Background()
	schema := graphtest.TestOAMCatalog

	s, err := Explorer{Graph: counted{g}, Schema: schema}.Summary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Exact || len(s.Assets) != len(oam.AssetList) || s.TotalAssets != int64(len(g.Assets)) ||
		s.TotalRelations != int64(len(g.Links)) {
		t.Fatalf("summary = %+v", s)
	}
	byType := map[string]int64{}
	for _, c := range s.Assets {
		byType[c.Type] = c.Count
	}
	if byType["FQDN"] != 8 || byType["Phone"] != 1 {
		t.Errorf("counts = %v", byType)
	}
	if _, ok := byType["CloudResource"]; !ok {
		t.Error("a type with no assets is not listed")
	}
	labels := map[string]int64{}
	for _, c := range s.Relations {
		labels[c.Label] = c.Count
	}
	if labels["node"] != 7 {
		t.Errorf("relations = %v", labels)
	}
	if _, ok := labels["subsidiary"]; !ok {
		t.Error("a label of the model with no relations is not listed")
	}

	// a database that cannot count: assets at least, relations not counted
	s, err = Explorer{Graph: g, Schema: schema}.Summary(ctx)
	if err != nil || s.Exact || s.TotalAssets != int64(len(g.Assets)) || s.TotalRelations != 0 {
		t.Errorf("summary without counts = %+v, %v", s, err)
	}
}

// Neighbours come a page at a time, in a stable order, filtered by type and
// label, with every neighbour counted.
func TestNeighbors(t *testing.T) {
	e := Explorer{Graph: exploreGraph()}
	ctx := context.Background()

	p, err := e.Neighbors(ctx, NeighborQuery{ID: "dom", Limit: 4})
	if err != nil {
		t.Fatal(err)
	}
	if p.Focus.ID != "dom" || p.Total != 9 || len(p.Nodes) != 4 || p.Next != 4 {
		t.Fatalf("first page = %+v", p)
	}
	if p.ByType["FQDN"] != 7 || p.ByType["IPAddress"] != 1 || p.ByType["Organization"] != 1 ||
		p.ByLabel["out:node"] != 7 || p.ByLabel["in:website"] != 1 {
		t.Errorf("counts = %v, %v", p.ByType, p.ByLabel)
	}
	if len(p.Edges) != 4 {
		t.Errorf("edges = %v", p.Edges)
	}

	seen := map[string]bool{}
	for off := 0; ; {
		p, err := e.Neighbors(ctx, NeighborQuery{ID: "dom", Limit: 4, Offset: off})
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range p.Nodes {
			if seen[n.ID] {
				t.Errorf("%s is on two pages", n.ID)
			}
			seen[n.ID] = true
		}
		if p.Next == 0 {
			break
		}
		off = p.Next
	}
	if len(seen) != 9 {
		t.Errorf("the pages hold %d neighbours, want 9", len(seen))
	}

	p, err = e.Neighbors(ctx, NeighborQuery{ID: "dom", Types: []string{"ipaddress"}})
	if err != nil || p.Total != 1 || p.Nodes[0].ID != "ip" || p.ByType["FQDN"] != 7 {
		t.Errorf("by type = %+v, %v", p, err)
	}
	p, err = e.Neighbors(ctx, NeighborQuery{ID: "dom", Direction: "in"})
	if err != nil || p.Total != 1 || p.Nodes[0].ID != "acme" {
		t.Errorf("incoming = %+v, %v", p, err)
	}
	p, err = e.Neighbors(ctx, NeighborQuery{ID: "dom", Labels: []string{"website"}})
	if err != nil || p.Total != 1 || len(p.Edges) != 1 || p.Edges[0].Label != "website" {
		t.Errorf("by label = %+v, %v", p, err)
	}
	if _, err := e.Neighbors(ctx, NeighborQuery{ID: "dom", Direction: "sideways"}); err == nil {
		t.Error("an unknown direction is accepted")
	}
	if _, err := e.Neighbors(ctx, NeighborQuery{ID: "missing"}); err == nil {
		t.Error("a missing asset has neighbours")
	}
}

// An asset's details hold its properties, its sources, its relationships
// by label and direction, and its owner with the way to it.
func TestDetail(t *testing.T) {
	e := Explorer{Graph: exploreGraph(), Schema: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}
	d, err := e.Detail(context.Background(), "dom")
	if err != nil {
		t.Fatal(err)
	}
	if d.Asset.ID != "dom" || d.Properties == nil || len(d.Evidence) != 3 ||
		strings.Join(d.Sources, ",") != "DNS,RDAP" {
		t.Errorf("detail = %+v", d)
	}
	counts := map[string]int{}
	for _, r := range d.Relations {
		counts[r.Direction+":"+r.Label] = r.Count
	}
	if counts["out:node"] != 7 || counts["in:website"] != 1 || counts["out:a_record"] != 1 {
		t.Errorf("relations = %v", d.Relations)
	}

	ip, err := e.Detail(context.Background(), "ip")
	if err != nil {
		t.Fatal(err)
	}
	if len(ip.Ownership.Owners) != 1 || ip.Ownership.Owners[0].Org.ID != "acme" ||
		len(ip.Ownership.Owners[0].Path) != 4 {
		t.Errorf("ownership = %+v", ip.Ownership)
	}
	if o, err := e.Owners(context.Background(), []string{"acme", "missing"}); err != nil || !o["acme"].Self ||
		len(o) != 1 {
		t.Errorf("owners = %+v, %v", o, err)
	}
}

// A relation's details give its two ends, its own fields and the evidence
// for it, read as a relation's evidence.
func TestRelation(t *testing.T) {
	g := exploreGraph()
	var link graph.Relation
	for _, r := range g.Links {
		if r.Label == "a_record" {
			link = r
		}
	}
	if link.ID == "" {
		t.Fatal("the test graph has no a_record relation")
	}
	link.Content = map[string]any{"rrtype": 1}
	for i := range g.Links {
		if g.Links[i].ID == link.ID {
			g.Links[i] = link
		}
	}
	if g.EvidenceByID == nil {
		g.EvidenceByID = map[string][]graph.Evidence{}
	}
	g.EvidenceByID[link.ID] = []graph.Evidence{{ID: "t1", SubjectID: link.ID, SourceID: "DNS", Kind: "SourceProperty"}}
	e := Explorer{Graph: g, Schema: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}

	d, err := e.Relation(context.Background(), link.ID, link.FromID, link.Label)
	if err != nil {
		t.Fatal(err)
	}
	if d.Relation.ID != link.ID || d.From.ID != link.FromID || d.To.ID != link.ToID || d.Properties == nil ||
		len(d.Evidence) != 1 || strings.Join(d.Sources, ",") != "DNS" {
		t.Errorf("relation = %+v", d)
	}
	if _, err := e.Relation(context.Background(), "missing", link.FromID, link.Label); err == nil {
		t.Error("a missing relation was found")
	}
	if _, err := e.Relation(context.Background(), link.ID, "", ""); err == nil {
		t.Error("a relation was read without the asset it leaves")
	}
}

// valueGraph searches attribute values.
type valueGraph struct{ graphtest.FakeGraph }

func (v valueGraph) FindByAttribute(_ context.Context, assetType, key, value string, contains bool,
	limit int) ([]graph.Asset, bool, error) {
	var out []graph.Asset
	for _, a := range v.Assets {
		c, _ := a.Content.(map[string]any)
		s, _ := c[key].(string)
		if a.Type == assetType && s != "" && strings.Contains(strings.ToLower(s), strings.ToLower(value)) {
			out = append(out, a)
		}
	}
	return out, false, nil
}

// A search finds a person by name and a phone number by its digits, an
// asset by its ID, and keeps to the types asked for.
func TestSearch(t *testing.T) {
	e := Explorer{Graph: valueGraph{exploreGraph()}}
	fields := []graph.AssetSearchSchema{{Type: "Person", Fields: []string{"full_name"}},
		{Type: "Phone", Fields: []string{"e164"}}, {Type: "FQDN", Fields: []string{"name"}}}
	ctx := context.Background()

	hits, err := e.Search(ctx, "Jane D", nil, fields)
	if err != nil || len(hits) != 1 || hits[0].ID != "jane" || hits[0].Field != "full_name" {
		t.Errorf("jane = %+v, %v", hits, err)
	}
	if hits, _ := e.Search(ctx, "5550100", nil, fields); len(hits) != 1 || hits[0].ID != "tel" {
		t.Errorf("phone = %+v", hits)
	}
	if hits, _ := e.Search(ctx, "tel", nil, fields); len(hits) == 0 || hits[0].Field != "id" {
		t.Errorf("by ID = %+v", hits)
	}
	if hits, _ := e.Search(ctx, "acme", []string{"Phone"}, fields); len(hits) != 0 {
		t.Errorf("types not kept: %+v", hits)
	}
	if _, err := e.Search(ctx, "a", nil, fields); err == nil {
		t.Error("a one-letter search is run")
	}
}

// A footprint fills the window with what an asset controls, joined to it by
// the relations that put each asset there, up to the limit asked for.
func TestFootprint(t *testing.T) {
	e := Explorer{Graph: graphtest.ServicesFixture(), Schema: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}
	ctx := context.Background()

	v, err := e.Footprint(ctx, "owasp.org", 0)
	if err != nil {
		t.Fatal(err)
	}
	if v.Root.ID != "owasp.org" || len(v.Nodes) < 2 || len(v.Edges) == 0 || v.Total < len(v.Nodes) {
		t.Fatalf("footprint = %+v", v)
	}
	drawn := map[string]bool{"owasp.org": true}
	for _, n := range v.Nodes {
		if drawn[n.ID] {
			t.Errorf("%s is listed twice", n.ID)
		}
		drawn[n.ID] = true
	}
	for _, r := range v.Edges {
		if !drawn[r.From] || !drawn[r.To] {
			t.Errorf("edge %s joins an asset not listed", r.ID)
		}
	}

	if v, err := e.Footprint(ctx, "owasp.org", 1); err != nil || len(v.Nodes) != 1 || !v.Truncated {
		t.Errorf("a footprint of one = %+v, %v", v, err)
	}
	if _, err := (Explorer{Graph: e.Graph}).Footprint(ctx, "owasp.org", 0); err == nil {
		t.Error("a footprint without semantics was found")
	}
}
