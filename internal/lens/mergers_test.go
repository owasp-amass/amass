// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/semantics"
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

// Everything stored: the airport that points to one company comes before
// another with as many landings, the reasons are plain and the notes follow.
func TestVisitsWithEverything(t *testing.T) {
	f := newMergersFixture(t, "Acme Holdings Inc")
	bentonville := graph.AirportVisits{Code: "KVBT", Name: "Example Municipal", City: "Bentonville AR", Lat: 36.35,
		Lon: -94.22}
	f.aircraft("N0AC1", history([]graph.AirportVisits{homeAirport, at(bentonville, 1), at(farAirport, 3)},
		[]graph.AirportVisits{at(bentonville, 1)}))
	f.aircraft("N0AC2", history(nil, []graph.AirportVisits{at(bentonville, 1)}))
	f.filings("acme", "0000000001",
		graph.MergerFiling{Form: "425", About: "A public statement about a proposed merger.", Date: "2026-09-01", Accession: "a"},
		graph.MergerFiling{Form: "DEFM14A", About: "The final document that asks a company's shareholders to vote on a " +
			"merger, an acquisition or a sale.", Date: "2026-10-05", Accession: "b",
			URL: "https://www.sec.gov/Archives/edgar/data/1/b.txt"},
		graph.MergerFiling{Form: "425", About: "A public statement about a proposed merger.", Date: "2026-09-20", Accession: "c"})

	r := f.find("acme")
	if got := codes(r.Visits); !slices.Equal(got, []string{"KVBT", "ZZA2"}) || r.Compared != 2 || r.TooShort {
		t.Fatalf("visits = %+v, compared %d", r.Visits, r.Compared)
	}
	company, _ := semantics.CompanyAtAirport("KVBT")
	if v := r.Visits[0]; v.PointsTo != company.Company || v.Landings != 3 || len(v.Aircraft) != 2 || len(v.Months) != 2 {
		t.Errorf("first visit = %+v", v)
	}
	if len(r.Regular) != 1 || r.Regular[0].Code != "ZZA1" || r.Regular[0].Landings != 52 || len(r.Landings) != 0 {
		t.Errorf("regular = %+v, landings = %+v", r.Regular, r.Landings)
	}
	wantText(t, r, `
Aircraft, visits and merger filings of Acme Holdings Inc: 2 aircraft, 3 filings, 2 visits worth a
look (5 reads).

Aircraft:
  N0AC1: Example Jet 500, registered to ACME HOLDINGS INC; 8 months stored, 2026-04 to 2026-11
  N0AC2: Example Jet 500, registered to ACME HOLDINGS INC; 8 months stored, 2026-04 to 2026-11

Merger filings by it or about it, the latest first:
  2026-10-05 DEFM14A: The final document that asks a company's shareholders to vote on a merger, an
    acquisition or a sale.
    https://www.sec.gov/Archives/edgar/data/1/b.txt
  2026-09-20 425: A public statement about a proposed merger.
  2026-09-01 425

Visits worth a look, at airports with a landing counted in 2026-10 or 2026-11 and none before:
  KVBT, Example Municipal, Bentonville AR (N0AC1, N0AC2; 2026-10, 2026-11)
    - no landing there in the earlier months counted: 6 for N0AC1, 6 for N0AC2
    - 3 landings by 2 aircraft
    - the airport points to one large company: `+company.Company+`
  ZZA2, Elsewhere NV (N0AC1; 2026-10)
    - no landing there in the earlier months counted: 6 for N0AC1
    - 3 landings by 1 aircraft

Regular airports, the most visited first:
  ZZA1, Example Field, Anytown NY: 52 landings by 2 aircraft in 7 months
`+visitsEnd)
}

// visitsEnd ends the text of a report with landings, and textEnd every
// other.
const (
	visitsEnd = `
Before reading anything into a visit:
  - Most visits like these have an ordinary reason: its plants, customers, suppliers, events,
    maintenance, fuel, or travel by others on a shared or chartered aircraft.
  - Many aircraft are hidden from flight trackers on request, so no visit shown does not mean that
    none was made.
  - A company named here is not part of the subject and must not be scanned without its permission.
` + textEnd
	textEnd = `
These are stored records, not a live feed.
`
)

// An organization with nothing stored is told what would store something.
func TestVisitsWithNothing(t *testing.T) {
	r := newMergersFixture(t, "Acme Holdings Inc").find("acme")
	if len(r.Facts()) != 0 || len(r.Notes) != 0 || len(r.TurnOn) != 2 {
		t.Errorf("report = %+v", r)
	}
	wantText(t, r, `
Aircraft, visits and merger filings of Acme Holdings Inc: 0 aircraft, 0 filings, 0 visits worth a
look (2 reads).

No aircraft is stored. Two sources, both off by default, store them: turn on
Organization->FAA-Aircraft-Registry for the aircraft registered to it, and Identifier->FlightAware
for the airports they land at.

No merger filing is stored. They are looked for by the company's name in the SEC's list of filers.
`+textEnd)

	// a graph with no organization of the domain, or an empty one, is no error
	f := newMergersFixture(t, "Acme Holdings Inc")
	f.add("owasp.org", "FQDN", map[string]any{"name": "owasp.org"})
	if r := f.find("owasp.org"); len(r.Aircraft)+len(r.Filings)+len(r.Owners) != 0 {
		t.Errorf("a domain alone = %+v", r)
	}
}

func TestVisitsWithFilingsOnly(t *testing.T) {
	f := newMergersFixture(t, "Acme Holdings Inc")
	f.filings("acme", "0000000001", graph.MergerFiling{Form: "S-4", Date: "2026-05-04", Accession: "a"})
	r := f.find("acme")
	if len(r.Notes) != 0 || len(r.TurnOn) != 2 {
		t.Errorf("report = %+v", r)
	}
	wantText(t, r, `
Aircraft, visits and merger filings of Acme Holdings Inc: 0 aircraft, 1 filing, 0 visits worth a
look (3 reads).

No aircraft is stored. Two sources, both off by default, store them: turn on
Organization->FAA-Aircraft-Registry for the aircraft registered to it, and Identifier->FlightAware
for the airports they land at.

Merger filings by it or about it, the latest first:
  2026-05-04 S-4
`+textEnd)
}

func TestVisitsWithAircraftOnly(t *testing.T) {
	f := newMergersFixture(t, "Acme Holdings Inc")
	f.aircraft("N0AC1", nil)
	r := f.find("acme")
	if len(r.Notes) != 0 || !slices.Equal(r.TurnOn, []string{"Identifier->FlightAware"}) || r.TooShort {
		t.Errorf("report = %+v", r)
	}
	wantText(t, r, `
Aircraft, visits and merger filings of Acme Holdings Inc: 1 aircraft, 0 filings, 0 visits worth a
look (3 reads).

Aircraft:
  N0AC1: Example Jet 500, registered to ACME HOLDINGS INC; no month of landings stored

No landing is stored for them. The source of landings is off by default: turn on
Identifier->FlightAware. It has none of an aircraft that is hidden on request.

No merger filing is stored. They are looked for by the company's name in the SEC's list of filers.
`+textEnd)
}

// With two months before the recent ones, no airport is called new: the
// landings are plain counts.
func TestVisitsWithShortHistory(t *testing.T) {
	f := newMergersFixture(t, "Acme Holdings Inc")
	f.aircraft("N0AC1", map[string][]graph.AirportVisits{"2026-08": {homeAirport}, "2026-09": {homeAirport},
		"2026-10": {at(farAirport, 2)}})
	r := f.find("acme")
	if !r.TooShort || r.Compared != 0 || len(r.Visits)+len(r.Regular) != 0 || len(r.Landings) != 2 ||
		!slices.Equal(r.NoRecord, []string{"2026-11"}) {
		t.Fatalf("report = %+v", r)
	}
	if facts := r.Facts(); !slices.Equal(facts, []string{"aircraft N0AC1"}) {
		t.Errorf("facts = %q", facts)
	}
	wantText(t, r, `
Aircraft, visits and merger filings of Acme Holdings Inc: 1 aircraft, 0 filings, 0 visits worth a
look (3 reads).

Aircraft:
  N0AC1: Example Jet 500, registered to ACME HOLDINGS INC; 3 of the 4 months stored, 2026-08 to
    2026-11

No merger filing is stored. They are looked for by the company's name in the SEC's list of filers.

No landing record of 2026-11 counts, so a visit then would not show here.

Too little history to call an airport new: every aircraft has fewer than 3 months that count before
2026-10. No visit is called worth a look. Every landing counted:
  ZZA1, Example Field, Anytown NY: 8 landings by 1 aircraft in 2 months
  ZZA2, Elsewhere NV: 2 landings by 1 aircraft in 1 month
`+visitsEnd)
}

// History is each aircraft's own: three aircraft with one earlier month each
// have no more of it than one of them.
func TestVisitsHistoryIsNotAddedUp(t *testing.T) {
	f := newMergersFixture(t, "Acme Holdings Inc")
	for reg, m := range map[string]string{"N0AC1": "2026-07", "N0AC2": "2026-08", "N0AC3": "2026-09"} {
		f.aircraft(reg, map[string][]graph.AirportVisits{m: {homeAirport}, "2026-10": {farAirport}, "2026-11": nil})
	}
	if r := f.find("acme"); !r.TooShort || len(r.Visits) != 0 || len(r.Landings) != 2 {
		t.Errorf("three months of three aircraft: %+v", r)
	}

	// the third month of one aircraft is enough
	store(&f, "N0AC1", graph.VisitsProperty, graph.VisitMonth{Month: "2026-06"})
	store(&f, "N0AC1", graph.VisitsProperty, graph.VisitMonth{Month: "2026-05"})
	r := f.find("acme")
	if r.TooShort || r.Compared != 1 || !slices.Equal(codes(r.Visits), []string{"ZZA2"}) {
		t.Fatalf("with three months of one: %+v", r)
	}
	want := []string{"no landing there in the earlier months counted: 3 of the last 5 for N0AC1",
		"too little history to say the same of N0AC2 (1 earlier month), N0AC3 (1 earlier month)",
		"3 landings by 3 aircraft"}
	if !slices.Equal(r.Visits[0].Reasons, want) {
		t.Errorf("reasons = %q", r.Visits[0].Reasons)
	}
}

// The landings of all the aircraft are read together, and a month that is
// not over is not read.
func TestVisitsAreOfAllAircraftAndClosedMonths(t *testing.T) {
	f := newMergersFixture(t, "Acme Holdings Inc")
	first := history([]graph.AirportVisits{farAirport}, nil)
	first["2026-12"] = []graph.AirportVisits{{Code: "ZZA9", Arrivals: 5}}
	f.aircraft("N0AC1", first)
	f.aircraft("N0AC2", map[string][]graph.AirportVisits{"2026-05": {farAirport}})
	r := f.find("acme")
	if len(r.Visits) != 0 || r.Aircraft[0].Months != 8 || r.Aircraft[0].Last != "2026-11" ||
		!slices.Equal(r.Recent, []string{"2026-10", "2026-11"}) {
		t.Errorf("report = %+v", r)
	}
	if text := r.Text(); strings.Contains(text, "ZZA9") || !strings.Contains(text, "No visit is worth a look") {
		t.Errorf("text:\n%s", text)
	}
}

// Where only an aircraft with no history of its own landed, nothing is called
// new: it may go there often. The other aircraft are judged all the same.
func TestVisitsOfANewAircraftAreNotJudged(t *testing.T) {
	f := newMergersFixture(t, "Acme Holdings Inc")
	f.aircraft("N0AC1", history([]graph.AirportVisits{farAirport}, nil))
	f.aircraft("N0AC3", map[string][]graph.AirportVisits{"2026-11": {farAirport, {Code: " zza3 ", Arrivals: 1},
		{Arrivals: 4}, {Code: "ZZA4"}}})
	r := f.find("acme")
	if !slices.Equal(codes(r.Visits), []string{"ZZA2"}) || r.NotJudged != 1 || r.Compared != 1 {
		t.Fatalf("report = %+v", r)
	}
	if want := "too little history to say the same of N0AC3 (0 earlier months)"; !slices.Contains(r.Visits[0].Reasons, want) {
		t.Errorf("reasons = %q", r.Visits[0].Reasons)
	}
	if !strings.Contains(r.Text(), "Not judged: 1 airport with no earlier landing counted, where only") {
		t.Errorf("text:\n%s", r.Text())
	}
}

// The landings of a large fleet are asked for a few aircraft at a time: the
// report says of how many it speaks.
func TestVisitsOfAFleetKnownInPart(t *testing.T) {
	f := newMergersFixture(t, "Acme Holdings Inc")
	f.aircraft("N0AC1", history([]graph.AirportVisits{farAirport}, nil))
	for _, reg := range []string{"N0AC2", "N0AC3", "N0AC4", "N0AC5"} {
		f.aircraft(reg, nil)
	}
	r := f.find("acme")
	if r.Compared != 1 || len(r.Aircraft) != 5 || len(r.TurnOn) != 0 || !slices.Equal(codes(r.Visits), []string{"ZZA2"}) {
		t.Errorf("report = %+v", r)
	}
	text := strings.Join(strings.Fields(r.Text()), " ")
	for _, want := range []string{"Compared with earlier months: 1 of 5 aircraft. The rest have fewer than 3 months",
		"N0AC2: Example Jet 500, registered to ACME HOLDINGS INC; no month of landings stored"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, r.Text())
		}
	}
}

// An aircraft with a gap in its months was seen for less time than the months
// go back, and the report says so.
func TestVisitsWithAGapInTheMonths(t *testing.T) {
	f := newMergersFixture(t, "Acme Holdings Inc")
	f.aircraft("N0AC1", map[string][]graph.AirportVisits{"2026-04": {homeAirport}, "2026-05": {homeAirport},
		"2026-06": {homeAirport}, "2026-10": {farAirport}, "2026-11": nil})
	r := f.find("acme")
	if len(r.Visits) != 1 || r.Visits[0].Reasons[0] !=
		"no landing there in the earlier months counted: 3 of the last 6 for N0AC1" {
		t.Errorf("visits = %+v", r.Visits)
	}
	if want := "5 of the 8 months stored, 2026-04 to 2026-11"; !strings.Contains(strings.Join(strings.Fields(r.Text()), " "), want) {
		t.Errorf("the text lacks %q:\n%s", want, r.Text())
	}
}

// An aircraft that was sold stays stored for the organization, and what its
// new owner does with it is not the organization's.
func TestVisitsLeaveOutSoldAircraft(t *testing.T) {
	const buyer = "Example Buyer LLC"
	for name, last := range map[string]graph.AircraftInfo{
		"to a known company": {Registration: "N0AC1", Registrant: buyer},
		"to anyone else":     {Registration: "N0AC1", Registrant: "ACME HOLDINGS INC", Former: true},
	} {
		f := newMergersFixture(t, "Acme Holdings Inc")
		f.aircraft("N0AC1", history([]graph.AirportVisits{farAirport}, nil))
		if r := f.find("acme"); len(r.Visits) != 1 || r.LeftOut != 0 {
			t.Fatalf("before it was sold %s: %+v", name, r)
		}
		f.recorded(last)
		r := f.find("acme")
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Aircraft)+len(r.Visits)+len(r.Regular)+len(r.Notes)+len(r.TurnOn) != 0 || r.LeftOut != 1 ||
			strings.Contains(string(raw)+r.Text(), buyer) {
			t.Errorf("sold %s: %s", name, raw)
		}
		wantText(t, r, `
Aircraft, visits and merger filings of Acme Holdings Inc: 0 aircraft, 0 filings, 0 visits worth a
look (3 reads).

No aircraft is registered to it by the last registry record.
Left out: 1 other aircraft, stored for it but not registered to it by the last registry record, or
without such a record.

No merger filing is stored. They are looked for by the company's name in the SEC's list of filers.
`+textEnd)
	}

	// nothing says whose an aircraft without a record is
	f := newMergersFixture(t, "Acme Holdings Inc")
	f.named(graph.AircraftIdentifier, "N0AC7")
	if r := f.find("acme"); len(r.Aircraft) != 0 || r.LeftOut != 1 {
		t.Errorf("without a record: %+v", r)
	}
}

// An aircraft is the organization's under any name it is stored with, and
// under no other that is like it.
func TestVisitsAircraftUnderItsNames(t *testing.T) {
	for registrant, own := range map[string]bool{"ACME HOLDINGS LLC": true, "Acme Group International Inc": true,
		"ACME FLIGHT CORP": true, "Acme Old Works Co": true, "ACME HOLDINGS AVIATION INC": false, "ACME": false, "": false} {
		f := newMergersFixture(t, "Acme Holdings Inc")
		f.g.Assets["acme"].Content.(map[string]any)["legal_name"] = "Acme Group International Inc."
		f.named("org_name", "Acme Flight Corporation")
		f.named("legal_name", "Acme Old Works Company")
		f.named("lei", registrant)
		f.aircraft("N0AC1", nil)
		f.recorded(graph.AircraftInfo{Registration: "N0AC1", Registrant: registrant})
		if r := f.find("acme"); (len(r.Aircraft) == 1) != own || r.LeftOut == 1 == own {
			t.Errorf("%q: %d aircraft, %d left out", registrant, len(r.Aircraft), r.LeftOut)
		}
	}
}

// One owner of a domain sold an aircraft to another: it is stored for both,
// and is the buyer's.
func TestVisitsOfAircraftSoldBetweenOwners(t *testing.T) {
	f := newMergersFixture(t, "Acme Holdings Inc")
	f.add("owasp.org", "FQDN", map[string]any{"name": "owasp.org"})
	f.add("dr", "DomainRecord", map[string]any{"domain": "owasp.org"})
	f.link("owasp.org", "registration", "dr")
	f.add("cr", "ContactRecord", map[string]any{"discovered_at": "https://rdap.example/owasp"})
	f.link("dr", "registrant_contact", "cr")
	f.link("cr", "organization", "acme")
	f.add("zeta", "Organization", map[string]any{"name": "Zeta Example Mills Inc"})
	f.link("cr", "organization", "zeta")
	f.aircraft("N0AC1", nil)
	f.link("zeta", "id", "N0AC1")
	f.recorded(graph.AircraftInfo{Registration: "N0AC1", Registrant: "ZETA EXAMPLE MILLS INC"})
	if r := f.find("owasp.org"); len(r.Owners) != 2 || len(r.Aircraft) != 1 || r.LeftOut != 0 {
		t.Errorf("report = %+v", r)
	}
}

// Of an aircraft it bought, only the months after the one of its registration
// count, and without a date all do.
func TestVisitsOfABoughtAircraft(t *testing.T) {
	record := graph.AircraftInfo{Registration: "N0AC1", Model: "Example Jet 500", Registrant: "ACME HOLDINGS INC"}
	months := history([]graph.AirportVisits{farAirport}, nil)
	months["2026-05"] = []graph.AirportVisits{farAirport} // the former owner's
	months["2026-06"] = []graph.AirportVisits{farAirport} // either's
	for since, counted := range map[string]int{"2026-06-20": 5, "2026-06-01": 5, "2026-07-01": 4, "2026-11-02": 0, "": 8,
		"June": 8} {
		f := newMergersFixture(t, "Acme Holdings Inc")
		f.aircraft("N0AC1", months)
		record.Since = since
		f.recorded(record)
		r := f.find("acme")
		if a := r.Aircraft[0]; a.Months != counted || a.NotCounted != 8-counted {
			t.Errorf("since %q: %+v", since, a)
		}
		// three earlier months of its own, and the former owner's visits aside
		if worth := counted == 5; (len(r.Visits) == 1) != worth || worth && r.Visits[0].Reasons[0] !=
			"no landing there in the earlier months counted: 3 for N0AC1" {
			t.Errorf("since %q: visits %+v", since, r.Visits)
		}
		if text := strings.Join(strings.Fields(r.Text()), " "); strings.Contains(text, "another company's") != (counted < 8) {
			t.Errorf("since %q:\n%s", since, text)
		}
	}

	f := newMergersFixture(t, "Acme Holdings Inc")
	f.aircraft("N0AC1", months)
	record.Since = "2026-11-02"
	f.recorded(record)
	r := f.find("acme")
	if len(r.TurnOn)+len(r.Notes) != 0 {
		t.Errorf("report = %+v", r)
	}
	wantText(t, r, `
Aircraft, visits and merger filings of Acme Holdings Inc: 1 aircraft, 0 filings, 0 visits worth a
look (3 reads).

Aircraft:
  N0AC1: Example Jet 500, registered to ACME HOLDINGS INC since 2026-11-02; no later month of
    landings stored
The months up to the one an aircraft was registered to it in are not counted: they may hold another
company's landings.

No month of landings counts yet, so there is nothing to compare.

No merger filing is stored. They are looked for by the company's name in the SEC's list of filers.
`+textEnd)
}

// A fleet with an aircraft it has long had, one it sold and one it bought.
func TestVisitsOfAChangingFleet(t *testing.T) {
	f := newMergersFixture(t, "Acme Holdings Inc")
	f.aircraft("N0AC1", history([]graph.AirportVisits{farAirport}, nil))
	f.aircraft("N0AC2", history([]graph.AirportVisits{{Code: "ZZA6", Arrivals: 7}}, nil))
	f.recorded(graph.AircraftInfo{Registration: "N0AC2", Registrant: "Example Buyer LLC"})
	f.aircraft("N0AC3", history([]graph.AirportVisits{{Code: "ZZA7", Arrivals: 2}}, []graph.AirportVisits{farAirport}))
	f.recorded(graph.AircraftInfo{Registration: "N0AC3", Model: "Example Turboprop 9", Registrant: "ACME HOLDINGS INC",
		Since: "2026-08-14"})
	wantText(t, f.find("acme"), `
Aircraft, visits and merger filings of Acme Holdings Inc: 2 aircraft, 0 filings, 1 visit worth a
look (5 reads).

Aircraft:
  N0AC1: Example Jet 500, registered to ACME HOLDINGS INC; 8 months stored, 2026-04 to 2026-11
  N0AC3: Example Turboprop 9, registered to ACME HOLDINGS INC since 2026-08-14; 3 later months
    stored, 2026-09 to 2026-11
Left out: 1 other aircraft, stored for it but not registered to it by the last registry record, or
without such a record.
The months up to the one an aircraft was registered to it in are not counted: they may hold another
company's landings.

No merger filing is stored. They are looked for by the company's name in the SEC's list of filers.

Compared with earlier months: 1 of 2 aircraft. The rest have fewer than 3 months that count before
2026-10, so an airport that is new here may be one they often land at.

Visits worth a look, at airports with a landing counted in 2026-10 or 2026-11 and none before:
  ZZA2, Elsewhere NV (N0AC1, N0AC3; 2026-10, 2026-11)
    - no landing there in the earlier months counted: 6 for N0AC1
    - too little history to say the same of N0AC3 (1 earlier month)
    - 2 landings by 2 aircraft
Not judged: 1 airport with no earlier landing counted, where only aircraft with too little history
landed.

Regular airports, the most visited first:
  ZZA1, Example Field, Anytown NY: 28 landings by 2 aircraft in 6 months
`+visitsEnd)
}

// A new airport near a place of the organization's own, whichever relation
// tells where that is, is set aside and counted.
func TestVisitsNearItsOwnPlacesAreSetAside(t *testing.T) {
	near := map[string]any{"latitude": 39.7, "longitude": -119.8} // about 22 km from farAirport
	for _, label := range []string{"hq_location", "hq_address", "legal_address", "street_address"} {
		f := newMergersFixture(t, "Acme Holdings Inc")
		f.aircraft("N0AC1", history([]graph.AirportVisits{farAirport, {Code: "ZZA5", Arrivals: 1}}, nil))
		f.add("geo", "GeoLocation", near)
		if label == "hq_location" {
			f.link("acme", label, "geo")
		} else {
			f.add("addr", "StreetAddress", map[string]any{"address": "1 Example Way"})
			f.link("acme", label, "addr")
			f.link("addr", "geolocation", "geo")
		}
		r := f.find("acme")
		// an airport whose position is not known is not taken for a near one
		if r.NearOwn != 1 || !slices.Equal(codes(r.Visits), []string{"ZZA5"}) {
			t.Errorf("%s: %d set aside, visits %+v", label, r.NearOwn, r.Visits)
		}
		if !strings.Contains(r.Text(), "Set aside: 1 airport with no earlier landing counted, within 40 km of one of its addresses") {
			t.Errorf("%s: the text does not count it:\n%s", label, r.Text())
		}

		f.add("geo", "GeoLocation", map[string]any{"latitude": 39.9, "longitude": -119.8}) // about 44 km
		if r := f.find("acme"); r.NearOwn != 0 || len(r.Visits) != 2 {
			t.Errorf("%s: a place 44 km away set aside %d", label, r.NearOwn)
		}
	}
}

// The subject is never the outside company an airport points to, under any
// name it is stored with, and a company whose name only has the same word is.
func TestVisitsDoNotNameTheSubject(t *testing.T) {
	visit := func(code string, f mergersFixture) MergersReport {
		f.aircraft("N0AC1", history([]graph.AirportVisits{{Code: code, Arrivals: 1}}, nil))
		r := f.find("acme")
		if len(r.Visits) != 1 {
			t.Fatalf("visits = %+v", r.Visits)
		}
		return r
	}
	for _, code := range []string{"KVBT", "KSGF", "KBRO", "KOLV", "KELM", "KMBS"} {
		company, ok := semantics.CompanyAtAirport(code)
		if !ok || len(company.Also) == 0 {
			t.Fatalf("%s points to %+v", code, company)
		}
		for _, name := range append([]string{company.Company + ", Inc.", strings.ToUpper(company.Company)}, company.Also...) {
			byName := newMergersFixture(t, name)
			byLegal := newMergersFixture(t, "Acme Holdings Inc")
			byLegal.g.Assets["acme"].Content.(map[string]any)["legal_name"] = name
			byID := newMergersFixture(t, "Acme Holdings Inc")
			byID.named("org_name", name)
			for _, f := range []mergersFixture{byName, byLegal, byID} {
				if r := visit(code, f); r.Visits[0].PointsTo != "" || strings.Contains(r.Text(), "points to one large company") {
					t.Errorf("%s is told of itself: %+v", name, r.Visits)
				}
			}
		}
		if r := visit(code, newMergersFixture(t, "Acme Holdings Inc")); r.Visits[0].PointsTo != company.Company {
			t.Errorf("%s: %+v", code, r.Visits)
		}
	}
	for name, code := range map[string]string{"Owens Corning": "KELM", "Dow Jones & Company, Inc.": "KMBS"} {
		if r := visit(code, newMergersFixture(t, name)); r.Visits[0].PointsTo == "" {
			t.Errorf("%s is taken for the company at %s", name, code)
		}
	}
}

func TestVisitOrder(t *testing.T) {
	visit := func(code, company string, landings int, months ...string) AirportVisit {
		return AirportVisit{AirportLandings: AirportLandings{Code: code, Landings: landings, Months: months}, PointsTo: company}
	}
	got := []AirportVisit{visit("ZZA7", "", 1, "2026-10"), visit("ZZA6", "", 9, "2026-10"),
		visit("ZZA5", "Example Stores", 1, "2026-10"), visit("ZZA4", "Example Mills", 4, "2026-10"),
		visit("ZZA3", "Example Foods", 4, "2026-10", "2026-11"), visit("ZZA2", "", 1, "2026-10")}
	slices.SortFunc(got, visitOrder)
	if want := []string{"ZZA3", "ZZA4", "ZZA5", "ZZA6", "ZZA2", "ZZA7"}; !slices.Equal(codes(got), want) {
		t.Errorf("order = %v, want %v", codes(got), want)
	}
}

// A domain is asked about through the organization that registered it, and
// a filing stored on two identifiers is one filing.
func TestVisitsOfADomainsOrganization(t *testing.T) {
	f := newMergersFixture(t, "Acme Holdings Inc")
	f.add("owasp.org", "FQDN", map[string]any{"name": "owasp.org"})
	f.add("dr", "DomainRecord", map[string]any{"domain": "owasp.org"})
	f.add("cr", "ContactRecord", map[string]any{"discovered_at": "https://rdap.example/owasp"})
	f.link("owasp.org", "registration", "dr")
	f.link("dr", "registrant_contact", "cr")
	f.link("cr", "organization", "acme")
	f.aircraft("N0AC1", nil)
	filing := graph.MergerFiling{Form: "S-4", Date: "2026-05-04", Accession: "a"}
	f.filings("acme", "0000000001", filing)
	f.filings("acme", "0000000002", filing, graph.MergerFiling{Form: "425", Date: "2026-06-04", Accession: "b"})

	r := f.find("owasp.org")
	if !slices.Equal(r.Owners, []string{"Acme Holdings Inc"}) || len(r.Aircraft) != 1 || len(r.Filings) != 2 ||
		r.Filings[0].Form != "425" || r.Filings[1].Company != "Acme Holdings Inc" {
		t.Errorf("report = %+v", r)
	}
	if want := []string{"aircraft N0AC1", "merger filing 425 2026-06-04", "merger filing S-4 2026-05-04"}; !slices.Equal(
		r.Facts(), want) {
		t.Errorf("facts = %q", r.Facts())
	}
	if !strings.Contains(r.Text(), "2026-06-04 425 (Acme Holdings Inc)") {
		t.Errorf("the text does not say whose filing it is:\n%s", r.Text())
	}
}

// A run its read limit stops says so.
func TestVisitsPartial(t *testing.T) {
	f := newMergersFixture(t, "Acme Holdings Inc")
	f.aircraft("N0AC1", history(nil, nil))
	r, err := FindMergers(context.Background(), f.g, postureCatalog(), f.g.Assets["acme"], LensLimits{MaxReads: 2})
	if err != nil {
		t.Fatal(err)
	}
	if partial, why := r.Partial(); !partial || why == "" || !strings.Contains(r.Text(), "Results are partial") {
		t.Errorf("partial = %v, %q:\n%s", partial, why, r.Text())
	}
}

func TestClosedMonths(t *testing.T) {
	// a month is over by UTC, and the window crosses a year
	now := time.Date(2026, 12, 31, 23, 0, 0, 0, time.FixedZone("", -5*3600))
	if got := closedMonths(now, 2); !slices.Equal(got, []string{"2026-11", "2026-12"}) {
		t.Errorf("months = %v", got)
	}
	if got := closedMonths(time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC), 2); !slices.Equal(got,
		[]string{"2026-11", "2026-12"}) {
		t.Errorf("in January: %v", got)
	}
}

// The page neither looks up nor links the company an airport points to: it
// is not an asset of the subject.
func TestVisitsPageDoesNotLinkTheCompany(t *testing.T) {
	at := slices.IndexFunc(ReportRules(), func(r ReportRule) bool { return r.Lens == LensMergers })
	if at < 0 {
		t.Fatal("report_tables.json lacks the lens")
	}
	found := false
	for _, table := range ReportRules()[at].Tables {
		for _, c := range table.Columns {
			if c.Path == "points_to" {
				found = true
				if c.Find || c.ID != "" || c.Kind != "" {
					t.Errorf("the column %+v leads to an asset", c)
				}
			}
		}
	}
	if !found {
		t.Error("no column says which company an airport points to")
	}
}
