// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import (
	"encoding/json"
	"slices"
	"strings"
	"sync"
)

// AirportCompany is the one large company an airport points to: a landing
// there is likelier to be a visit to it than at an airport many companies
// share. Share orders airports; it is not a probability.
type AirportCompany struct {
	City    string `json:"city"`
	Company string `json:"company"`
	// Also are the company's other names: its legal name, former names and
	// common ones.
	Also  []string `json:"also"`
	Share int      `json:"share"` // percent of the likely reasons to land there
	Km    int      `json:"km"`    // by road to the company's headquarters
}

var airportCompanies = sync.OnceValue(func() map[string]AirportCompany {
	var f struct {
		Airports map[string]AirportCompany `json:"airports"`
	}
	if err := json.Unmarshal(File("airport_companies.json"), &f); err != nil {
		panic("airport_companies.json: " + err.Error())
	}
	return f.Airports
})

// CompanyAtAirport returns the large company the airport with an ICAO code
// points to, and false for an airport that points to none.
func CompanyAtAirport(code string) (AirportCompany, bool) {
	c, ok := airportCompanies()[strings.ToUpper(strings.TrimSpace(code))]
	return c, ok
}

// Named reports whether a name is the company's: the same organization's
// (SameOrgName) as its name here or one of its other names. A name that only
// contains one of them is another company's, as Owens Corning is not Corning.
func (c AirportCompany) Named(name string) bool {
	name = strings.ReplaceAll(name, "\u2019", "'") // the apostrophe of typeset text
	return SameOrgName(name, c.Company) || slices.ContainsFunc(c.Also, func(also string) bool {
		return SameOrgName(name, also)
	})
}
