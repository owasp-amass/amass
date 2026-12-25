// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import (
	"slices"
	"testing"
)

func TestCompanyAtAirport(t *testing.T) {
	if c, ok := CompanyAtAirport(" kvbt "); !ok || c.Company != "Walmart" || c.Share < 25 {
		t.Errorf("Bentonville = %+v, %v", c, ok)
	}
	// an airport many large companies share points to none of them
	if c, ok := CompanyAtAirport("KTEB"); ok {
		t.Errorf("Teterboro points to %+v", c)
	}
	for code, c := range airportCompanies() {
		if len(code) != 4 || c.Company == "" || c.City == "" || c.Share < 25 || c.Share > 100 || c.Km < 0 || c.Km > 100 {
			t.Errorf("%s = %+v", code, c)
		}
	}
}

// The company is known by its legal, former and common names, and a name that
// only contains one of its names is another company's.
func TestAirportCompanyNamed(t *testing.T) {
	for _, tc := range []struct {
		code, name string
		own        bool
	}{
		{"KSGF", "O'Reilly Automotive, Inc.", true},
		{"KSGF", "O\u2019Reilly Automotive Inc.", true},
		{"KSGF", "O REILLY AUTOMOTIVE INC", true},
		{"KBRO", "Space Exploration Technologies Corp.", true},
		{"KOLV", "Federal Express Corporation", true},
		{"KOLV", "FEDEX CORP", true},
		{"KLAL", "Publix Super Markets, Inc.", true},
		{"KVBT", "WAL MART STORES INC", true},
		{"KAZO", "Striker Corp", true}, // a misspelling
		{"KELM", "Corning Incorporated", true},
		{"KELM", "Owens Corning", false},
		{"KELM", "Corning Natural Gas Corporation", false},
		{"KMBS", "The Dow Chemical Company", true},
		{"KMBS", "Dow Jones & Company, Inc.", false},
		{"KMBS", "Dow Jones", false},
		{"KVBT", "Acme Holdings Inc", false},
		{"KVBT", "", false},
	} {
		c, ok := CompanyAtAirport(tc.code)
		if !ok || c.Named(tc.name) != tc.own {
			t.Errorf("%q is %s = %v", tc.name, c.Company, !tc.own)
		}
	}
}

// A company's rows give it the same names, each adds one to the others, and
// no name is two companies'.
func TestAirportCompanyNames(t *testing.T) {
	rows := airportCompanies()
	for code, c := range rows {
		keys := []string{OrgNameKey(c.Company)}
		for _, name := range c.Also {
			key := OrgNameKey(name)
			if key == "" || slices.Contains(keys, key) {
				t.Errorf("%s: %q adds no name to %s", code, name, c.Company)
			}
			keys = append(keys, key)
		}
		for other, o := range rows {
			if o.Company == c.Company {
				if !slices.Equal(o.Also, c.Also) {
					t.Errorf("%s and %s give %s different names", code, other, c.Company)
				}
				continue
			}
			for _, name := range append([]string{c.Company}, c.Also...) {
				if o.Named(name) {
					t.Errorf("%q is both %s and %s", name, c.Company, o.Company)
				}
			}
		}
	}
}
