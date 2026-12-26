// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"cmp"
	"context"
	"slices"
)

// AircraftIdentifier is the type of an Identifier that is an aircraft's
// registration, or tail number: Organization --id--> Identifier, whose
// UniqueID is "aircraft_registration:N0AC1". The Open Asset Model has no
// aircraft type.
const AircraftIdentifier = "aircraft_registration"

// IsAircraft reports whether the asset is an aircraft's registration. Unlike an
// organization's other identifiers it does not say who the organization is: an
// aircraft is sold, and companies share one, so two organizations that hold
// the same registration are no likelier to be one.
func IsAircraft(a Asset) bool {
	return a.Type == "Identifier" && ContentString(a, "id_type") == AircraftIdentifier
}

// The properties the aircraft sources store, each a JSON value.
const (
	// AircraftProperty, on an aircraft registration, says what the aircraft
	// is and who it is registered to (AircraftInfo).
	AircraftProperty = "aircraft"
	// VisitsProperty, on an aircraft registration, is one closed month of
	// the airports the aircraft landed at (VisitMonth). Nothing finer than a
	// month is stored, and never where an aircraft is now.
	VisitsProperty = "aircraft_visits"
)

// AircraftInfo is what an aircraft registry says of a registration.
type AircraftInfo struct {
	Registration string `json:"registration"`
	Model        string `json:"model,omitempty"`      // manufacturer and model
	Registrant   string `json:"registrant,omitempty"` // the company it is registered to
	Year         int    `json:"year,omitempty"`       // of manufacture
	// Since is when it was registered to the registrant, "2024-05-17": where
	// it landed before then says nothing of the registrant.
	Since string `json:"since,omitempty"`
	// Former says that the aircraft was registered to the registrant and is
	// no longer.
	Former bool   `json:"former,omitempty"`
	Source string `json:"source,omitempty"`
}

// VisitMonth is one month of an aircraft's landings, by airport.
type VisitMonth struct {
	Month    string          `json:"month"` // "2026-10"
	Airports []AirportVisits `json:"airports"`
	Source   string          `json:"source,omitempty"`
}

// AirportVisits is how often an aircraft landed at an airport in a month.
type AirportVisits struct {
	Code     string  `json:"code"` // the ICAO code, or the local one
	Name     string  `json:"name,omitempty"`
	City     string  `json:"city,omitempty"`
	Lat      float64 `json:"lat,omitempty"` // Lat and Lon are 0 when not known
	Lon      float64 `json:"lon,omitempty"`
	Arrivals int     `json:"arrivals"`
}

// Arrivals is the month's landings at every airport.
func (m VisitMonth) Arrivals() int {
	n := 0
	for _, a := range m.Airports {
		n += a.Arrivals
	}
	return n
}

// Aircraft returns what registries said of an aircraft registration, the last
// seen first. An aircraft that changed hands has a record for each company it
// was stored for.
func Aircraft(ctx context.Context, g Graph, id string) ([]AircraftInfo, error) {
	return records(ctx, g, id, AircraftProperty, func(a AircraftInfo) bool { return a.Registration != "" })
}

// AircraftOf returns the aircraft with a registration when it is registered to
// the company that is reports true for, and false when it was sold: the last
// record says that it no longer is the company's, or names another company.
func AircraftOf(ctx context.Context, g Graph, id string, is func(registrant string) bool) (AircraftInfo, bool, error) {
	found, err := Aircraft(ctx, g, id)
	if err != nil || len(found) == 0 || found[0].Former || !is(found[0].Registrant) {
		return AircraftInfo{}, false, err
	}
	return found[0], true, nil
}

// VisitMonths returns the stored months of an aircraft's landings, the
// earliest first. Of two records of one month, the one with more landings is
// returned: a source that was still filling in the month saw fewer.
func VisitMonths(ctx context.Context, g Graph, id string) ([]VisitMonth, error) {
	found, err := records(ctx, g, id, VisitsProperty, func(m VisitMonth) bool { return len(m.Month) == len("2006-01") })
	if err != nil {
		return nil, err
	}

	slices.SortFunc(found, func(a, b VisitMonth) int {
		return cmp.Or(cmp.Compare(a.Month, b.Month), cmp.Compare(b.Arrivals(), a.Arrivals()), cmp.Compare(a.Source, b.Source))
	})
	return slices.CompactFunc(found, func(a, b VisitMonth) bool { return a.Month == b.Month }), nil
}
