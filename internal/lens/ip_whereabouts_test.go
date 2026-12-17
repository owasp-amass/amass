// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// ipGraph is a made-up address two sources place in one city and three
// sources name a country for, the network's own geofeed among them.
func ipGraph(countries map[string]string) graphtest.FakeGraph {
	g := graphtest.FakeGraph{Assets: map[string]graph.Asset{}, EvidenceByID: map[string][]graph.Evidence{}}
	g.Assets["ip1"] = graph.Asset{ID: "ip1", Type: "IPAddress", Key: "198.51.100.7",
		Content: map[string]any{"ip": "198.51.100.7", "type": "IPv4"}}
	g.Assets["geo1"] = graph.Asset{ID: "geo1", Type: "GeoLocation", Key: "42.1,-75.2",
		Content: map[string]any{"latitude": 42.1, "longitude": -75.2, "uncertainty": 25000.0}}
	g.Links = append(g.Links, graph.Relation{ID: "g1", FromID: "ip1", ToID: "geo1", Label: "geolocation",
		Type: "SimpleRelation"})
	for _, s := range []string{"DB-IP", "RIPE-IPmap"} {
		g.EvidenceByID["g1"] = append(g.EvidenceByID["g1"], graph.Evidence{SubjectID: "g1", SourceID: s, Kind: "source"})
	}
	prop := func(name, value, source string) {
		g.EvidenceByID["ip1"] = append(g.EvidenceByID["ip1"], graph.Evidence{SubjectID: "ip1", Collector: source,
			Kind: "SimpleProperty", Property: map[string]any{"property_name": name, "property_value": value,
				"source": source}})
	}
	for source, country := range countries {
		prop(graph.GeoCountryProperty, country, source)
	}
	prop(graph.GeofeedProperty, "https://noc.acme.example/geofeed.csv", "Geofeed")
	return g
}

// Sources that agree are said to; the position is given with its sources.
func TestIPWhereaboutsAgree(t *testing.T) {
	g := ipGraph(map[string]string{"DB-IP": "US", "RIPE-IPmap": "US", "Geofeed": "us"})
	w := IPWhereaboutsOf(context.Background(), g, g.Assets["ip1"])
	if w == nil || w.Disagree || len(w.Countries) != 1 || len(w.Positions) != 1 {
		t.Fatalf("%+v", w)
	}
	if p := w.Positions[0]; p.Latitude != 42.1 || p.Uncertainty != 25000 || len(p.Sources) != 2 {
		t.Errorf("position %+v", p)
	}
	if c := w.Countries[0]; c.Country != "US" || len(c.Sources) != 3 ||
		c.Geofeed != "https://noc.acme.example/geofeed.csv" {
		t.Errorf("country %+v", c)
	}
	if want := "DB-IP, the network's own geofeed and RIPE-IPmap say US."; w.Summary != want {
		t.Errorf("summary %q, want %q", w.Summary, want)
	}
}

// Sources that name different countries are flagged, the most sources first.
func TestIPWhereaboutsDisagree(t *testing.T) {
	g := ipGraph(map[string]string{"DB-IP": "US", "RIPE-IPmap": "US", "Geofeed": "DE"})
	w := IPWhereaboutsOf(context.Background(), g, g.Assets["ip1"])
	if w == nil || !w.Disagree || len(w.Countries) != 2 || w.Countries[0].Country != "US" {
		t.Fatalf("%+v", w)
	}
	if w.Countries[0].Geofeed != "" || w.Countries[1].Geofeed == "" {
		t.Errorf("the geofeed's URL goes with the geofeed's country: %+v", w.Countries)
	}
	if want := "The sources disagree: DB-IP and RIPE-IPmap say US; the network's own geofeed says DE."; w.Summary != want {
		t.Errorf("summary %q, want %q", w.Summary, want)
	}
}

// Another asset, and an address nothing places, have no whereabouts.
func TestIPWhereaboutsNone(t *testing.T) {
	g := graphtest.FakeGraph{Assets: map[string]graph.Asset{
		"ip2": {ID: "ip2", Type: "IPAddress", Key: "203.0.113.9"},
		"d1":  {ID: "d1", Type: "FQDN", Key: "acme.example"}}}
	for _, id := range []string{"ip2", "d1"} {
		if w := IPWhereaboutsOf(context.Background(), g, g.Assets[id]); w != nil {
			t.Errorf("%s: %+v", id, w)
		}
	}
}
