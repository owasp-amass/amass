// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// addressGraph is a made-up street address with its position, and an
// organization two collectors listed at it, with an EIN, its name as an
// identifier, and a website a place listing named.
func addressGraph() graphtest.FakeGraph {
	g := graphtest.FakeGraph{Assets: map[string]graph.Asset{}, EvidenceByID: map[string][]graph.Evidence{}}
	add := func(id, typ string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: content}
	}
	link := func(id, from, to, label string, sources ...string) {
		g.Links = append(g.Links, graph.Relation{ID: id, FromID: from, ToID: to, Label: label, Type: "SimpleRelation"})
		for _, s := range sources {
			g.EvidenceByID[id] = append(g.EvidenceByID[id], graph.Evidence{SubjectID: id, SourceID: s, Kind: "source"})
		}
	}

	add("loc1", "StreetAddress", map[string]any{"address": "100 MAIN ST, ANYTOWN, NY 13500, US"})
	add("geo1", "GeoLocation", map[string]any{"latitude": 43.1, "longitude": -75.2})
	add("org1", "Organization", map[string]any{"name": "Acme Example"})
	add("cr1", "ContactRecord", nil)
	add("cr2", "ContactRecord", nil)
	add("ein1", "Identifier", map[string]any{"id": "99-0000001", "id_type": "EIN"})
	add("name1", "Identifier", map[string]any{"id": "Acme Example", "id_type": "org_name"})
	add("url1", "URL", map[string]any{"url": "https://www.acme.example/", "host": "www.acme.example"})

	link("g1", "loc1", "geo1", "geolocation", "Census-Geocoder")
	link("s1", "cr1", "loc1", "street_address", "IRS-EO-BMF")
	link("o1", "cr1", "org1", "organization", "IRS-EO-BMF")
	link("s2", "cr2", "loc1", "street_address", "Overture-Places")
	link("o2", "cr2", "org1", "organization", "Overture-Places")
	link("i1", "org1", "ein1", "id", "IRS-EO-BMF")
	link("i2", "org1", "name1", "id", "IRS-EO-BMF")
	link("w1", "org1", "url1", "website", "Overture-Places")
	g.EvidenceByID["w1"] = append(g.EvidenceByID["w1"], graph.Evidence{SubjectID: "w1", Kind: "property",
		Property: map[string]any{"property_name": "website_page", "property_value": "a place listing"}})
	return g
}

// The view of an address gives its position, and each organization at it
// with who listed it, its identifiers other than its names, and its
// websites, a listed page marked as one.
func TestAtAddress(t *testing.T) {
	g := addressGraph()
	v, err := AtAddress(context.Background(), g, nil, g.Assets["loc1"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}

	if v.Address != "100 MAIN ST, ANYTOWN, NY 13500, US" || v.Shared || v.Total != 1 {
		t.Fatalf("view %+v", v)
	}
	if p := v.Position; p == nil || p.Latitude != 43.1 || p.Longitude != -75.2 ||
		fmt.Sprint(p.Sources) != "[Census-Geocoder]" {
		t.Errorf("position %+v", v.Position)
	}

	o := v.Orgs[0]
	if o.ID != "org1" || fmt.Sprint(o.Sources) != "[IRS-EO-BMF Overture-Places]" {
		t.Errorf("organization %+v", o)
	}
	if len(o.Identifiers) != 1 || o.Identifiers[0] != (AddressIdentifier{Type: "EIN", ID: "99-0000001"}) {
		t.Errorf("identifiers %+v", o.Identifiers)
	}
	if len(o.Websites) != 1 || o.Websites[0].Host != "www.acme.example" || o.Websites[0].Page != "a place listing" {
		t.Errorf("websites %+v", o.Websites)
	}
}

// A shared address lists its organizations without describing them.
func TestAtAddressShared(t *testing.T) {
	g := addressGraph()
	for i := 0; i < PivotSharedAddressOrgs; i++ {
		org, cr := fmt.Sprintf("org%d", i+10), fmt.Sprintf("cr%d", i+10)
		g.Assets[org] = graph.Asset{ID: org, Type: "Organization", Key: org, Content: map[string]any{"name": org}}
		g.Assets[cr] = graph.Asset{ID: cr, Type: "ContactRecord", Key: cr}
		g.Links = append(g.Links,
			graph.Relation{ID: "s" + cr, FromID: cr, ToID: "loc1", Label: "street_address"},
			graph.Relation{ID: "o" + cr, FromID: cr, ToID: org, Label: "organization"})
	}

	v, err := AtAddress(context.Background(), g, nil, g.Assets["loc1"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if !v.Shared || v.Total != PivotSharedAddressOrgs+1 || len(v.Orgs) != v.Total {
		t.Fatalf("shared %v, total %d, organizations %d", v.Shared, v.Total, len(v.Orgs))
	}
	for _, o := range v.Orgs {
		if len(o.Identifiers) != 0 || len(o.Websites) != 0 {
			t.Errorf("an organization at a shared address was described: %+v", o)
		}
	}
}

// Only a street address has a view.
func TestAtAddressOfAnotherType(t *testing.T) {
	g := addressGraph()
	if _, err := AtAddress(context.Background(), g, nil, g.Assets["org1"], LensLimits{}); err == nil {
		t.Error("an organization was read as an address")
	}
}

// addressResolver finds stored assets by an exact field, as the database
// does.
type addressResolver struct{ graphtest.FakeGraph }

func (g addressResolver) ResolveAsset(_ context.Context, s graph.AssetSelector, _ int) (graph.AssetResolution, error) {
	out := graph.AssetResolution{Query: s}
	for _, a := range g.Assets {
		if a.Type == s.Type && graph.ContentString(a, s.Field) == s.Value {
			out.Candidates = append(out.Candidates, graph.OrganizationCandidate{Asset: a})
		}
	}
	return out, nil
}

// An address is found by its ID, as stored, or written in another case and
// spacing; another asset's ID and an address not stored are refused.
func TestFindAddress(t *testing.T) {
	g := addressResolver{addressGraph()}
	ctx := context.Background()
	for _, text := range []string{"loc1", "100 MAIN ST, ANYTOWN, NY 13500, US", " 100 main st ,  anytown, ny 13500, us "} {
		a, several, err := FindAddress(ctx, g, text)
		if err != nil || len(several) != 0 || a.ID != "loc1" {
			t.Errorf("%q: %v %v %v", text, a.ID, several, err)
		}
	}
	if _, _, err := FindAddress(ctx, g, "org1"); err == nil {
		t.Error("an organization's ID was taken for an address")
	}
	if _, _, err := FindAddress(ctx, g, "1 Nowhere Rd"); !errors.Is(err, ErrAddressNotStored) {
		t.Errorf("an address not stored: %v", err)
	}
}

// The text names the position, each organization with who listed it, its
// identifiers and its websites, a listed one as a candidate only.
func TestAddressViewText(t *testing.T) {
	g := addressGraph()
	v, err := AtAddress(context.Background(), g, nil, g.Assets["loc1"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	text := v.Text()
	for _, want := range []string{"At 100 MAIN ST, ANYTOWN, NY 13500, US", "On the map at 43.10000, -75.20000 (Census-Geocoder)",
		"1 organization is listed at it", "Acme Example", "listed by IRS-EO-BMF, Overture-Places", "EIN 99-0000001",
		"website www.acme.example (listed: a candidate only)"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
}
