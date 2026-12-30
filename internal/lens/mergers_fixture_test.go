// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// mergersFixture is one organization with what a test stores on it, on a day
// whose last two closed months are 2026-10 and 2026-11.
type mergersFixture struct {
	t *testing.T
	g graphtest.VendorGraph
}

func newMergersFixture(t *testing.T, name string) mergersFixture {
	t.Helper()
	now := mergersNow
	t.Cleanup(func() { mergersNow = now })
	mergersNow = func() time.Time { return time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC) }

	f := mergersFixture{t: t, g: graphtest.VendorGraph{PlannedGraph: graphtest.PlannedGraph{FakeGraph: graphtest.FakeGraph{
		Assets: map[string]graph.Asset{}, EvidenceByID: map[string][]graph.Evidence{}}}}}
	f.add("acme", "Organization", map[string]any{"name": name})
	return f
}

func (f mergersFixture) add(id, typ string, content map[string]any) {
	f.g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: content}
}

func (f *mergersFixture) link(from, label, to string) {
	f.g.Links = append(f.g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
		Label: label, Type: "SimpleRelation"})
}

// store adds a record to an asset, last seen after those it has.
func store[T graph.AircraftInfo | graph.VisitMonth | graph.MergerFiling](f *mergersFixture, id, property string, v T) {
	f.t.Helper()
	value, err := graph.EncodeProperty(v)
	if err != nil {
		f.t.Fatal(err)
	}
	ev := graphtest.SimpleProp(property, value)
	ev.LastSeen = time.Date(2026, 12, 1, 0, len(f.g.EvidenceByID[id]), 0, 0, time.UTC)
	f.g.EvidenceByID[id] = append(f.g.EvidenceByID[id], ev)
}

// recorded stores what a registry says of an aircraft, after what it said.
func (f *mergersFixture) recorded(info graph.AircraftInfo) {
	f.t.Helper()
	store(f, info.Registration, graph.AircraftProperty, info)
}

// named stores a name of the organization as an identifier.
func (f *mergersFixture) named(typ, name string) {
	f.add(typ+":"+name, "Identifier", map[string]any{"unique_id": typ + ":" + name, "id": name, "id_type": typ})
	f.link("acme", "id", typ+":"+name)
}

// aircraft stores a registration of the fixture's organization with its
// landings, by month.
func (f *mergersFixture) aircraft(registration string, months map[string][]graph.AirportVisits) {
	f.t.Helper()
	f.add(registration, "Identifier", map[string]any{"unique_id": graph.AircraftIdentifier + ":" + registration,
		"id": registration, "id_type": graph.AircraftIdentifier})
	f.link("acme", "id", registration)
	f.recorded(graph.AircraftInfo{Registration: registration, Model: "Example Jet 500",
		Registrant: strings.ToUpper(graph.ContentString(f.g.Assets["acme"], "name")), Source: "Example registry"})
	for m, airports := range months {
		store(f, registration, graph.VisitsProperty, graph.VisitMonth{Month: m, Airports: airports})
	}
}

// filings stores merger filings on an SEC identifier of an organization.
func (f *mergersFixture) filings(org, cik string, filings ...graph.MergerFiling) {
	f.t.Helper()
	f.add("cik-"+cik, "Identifier", map[string]any{"unique_id": "SEC CIK:" + cik, "id": cik, "id_type": "SEC CIK"})
	f.link(org, "id", "cik-"+cik)
	for _, m := range filings {
		store(f, "cik-"+cik, graph.MergerFilingProperty, m)
	}
}

// find runs the lens and checks what holds for every report: its lines fit
// a terminal and no fact names a company an airport points to.
func (f mergersFixture) find(root string) MergersReport {
	f.t.Helper()
	r, err := FindMergers(context.Background(), f.g, postureCatalog(), f.g.Assets[root], LensLimits{})
	if err != nil {
		f.t.Fatal(err)
	}
	for _, line := range strings.Split(r.Text(), "\n") {
		if utf8.RuneCountInString(line) > mergersWidth && !strings.Contains(line, "https://") {
			f.t.Errorf("a line is wider than %d columns: %q", mergersWidth, line)
		}
		if strings.HasSuffix(line, " ") {
			f.t.Errorf("a line ends with a space: %q", line)
		}
	}
	for _, v := range r.Visits {
		if v.PointsTo != "" && strings.Contains(strings.Join(r.Facts(), "\n"), v.PointsTo) {
			f.t.Errorf("the facts name %s: %q", v.PointsTo, r.Facts())
		}
	}
	return r
}

var (
	homeAirport = graph.AirportVisits{Code: "ZZA1", Name: "Example Field", City: "Anytown NY", Lat: 43.1, Lon: -75.2,
		Arrivals: 4}
	farAirport = graph.AirportVisits{Code: "ZZA2", City: "Elsewhere NV", Lat: 39.5, Lon: -119.8, Arrivals: 1}
)

// at is an airport with a number of landings.
func at(a graph.AirportVisits, arrivals int) graph.AirportVisits {
	a.Arrivals = arrivals
	return a
}

// history is six months of landings at the home airport before the recent
// ones, with the recent months given.
func history(october, november []graph.AirportVisits) map[string][]graph.AirportVisits {
	out := map[string][]graph.AirportVisits{"2026-10": october, "2026-11": november}
	for _, m := range []string{"2026-04", "2026-05", "2026-06", "2026-07", "2026-08", "2026-09"} {
		out[m] = []graph.AirportVisits{homeAirport}
	}
	return out
}

func codes(visits []AirportVisit) []string {
	var out []string
	for _, v := range visits {
		out = append(out, v.Code)
	}
	return out
}

func wantText(t *testing.T, r MergersReport, want string) {
	t.Helper()
	if got := r.Text(); got != strings.TrimPrefix(want, "\n") {
		t.Errorf("text:\n%s\nwant:\n%s", got, want)
	}
}
