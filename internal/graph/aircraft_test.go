// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"context"
	"testing"

	oamgen "github.com/owasp-amass/open-asset-model/general"
)

func month(name string, arrivals int) VisitMonth {
	return VisitMonth{Month: name, Airports: []AirportVisits{{Code: "ZZA1", Lat: 43.1, Lon: -75.2, Arrivals: arrivals}}}
}

func TestVisitMonthsAreInOrderAndOnceEach(t *testing.T) {
	g := propertyGraph{props: []*oamgen.SimpleProperty{
		property(t, VisitsProperty, month("2026-10", 2)),
		property(t, VisitsProperty, month("2026-08", 1)),
		property(t, VisitsProperty, month("2026-10", 5)),
		property(t, VisitsProperty, month("", 9)),
		{PropertyName: VisitsProperty, PropertyValue: "not a record"},
		property(t, AircraftProperty, AircraftInfo{Registration: "N0AC1", Model: "Example Jet"}),
	}}
	got, err := VisitMonths(context.Background(), g, "1")
	if err != nil || len(got) != 2 || got[0].Month != "2026-08" || got[1].Month != "2026-10" || got[1].Arrivals() != 5 {
		t.Errorf("months = %+v, %v", got, err)
	}
	if got[1].Airports[0].Lat != 43.1 {
		t.Errorf("the airport's position was lost: %+v", got[1].Airports[0])
	}

	info, err := Aircraft(context.Background(), g, "1")
	if err != nil || len(info) != 1 || info[0].Model != "Example Jet" {
		t.Errorf("aircraft = %+v, %v", info, err)
	}
}

// An aircraft is the company's that the last record names, and nobody's here
// once that record says it is no longer registered to it.
func TestAircraftFollowsItsOwner(t *testing.T) {
	record := func(registrant string, former bool) *oamgen.SimpleProperty {
		return property(t, AircraftProperty, AircraftInfo{Registration: "N0AC1", Registrant: registrant, Former: former})
	}
	for name, tc := range map[string]struct {
		props []*oamgen.SimpleProperty
		owner string // of the two companies, or neither
	}{
		"held":            {[]*oamgen.SimpleProperty{record("Acme", false)}, "Acme"},
		"sold to a known": {[]*oamgen.SimpleProperty{record("Acme", false), record("Beta", false)}, "Beta"},
		"bought back":     {[]*oamgen.SimpleProperty{record("Beta", false), record("Acme", false)}, "Acme"},
		"sold to unknown": {[]*oamgen.SimpleProperty{record("Acme", false), record("Acme", true)}, ""},
		"never described": {nil, ""},
	} {
		for _, company := range []string{"Acme", "Beta"} {
			_, held, err := AircraftOf(context.Background(), propertyGraph{props: tc.props}, "1",
				func(registrant string) bool { return registrant == company })
			if err != nil || held != (company == tc.owner) {
				t.Errorf("%s: held by %s = %v, %v", name, company, held, err)
			}
		}
	}
}
