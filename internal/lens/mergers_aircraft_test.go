// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v6/internal/graph"
)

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
