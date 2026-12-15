// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"testing"

	"github.com/owasp-amass/open-asset-model/contact"
)

// The street line is read without libpostal: number, street, then unit, or
// a unit written first.
func TestSplitStreetLine(t *testing.T) {
	for line, want := range map[string][3]string{
		"100 Main Street":        {"100", "Main Street", ""},
		"100 Main St, Suite 200": {"100", "Main St", "Suite 200"},
		"12A North Ave Ste. 3":   {"12A", "North Ave", "Ste. 3"},
		"7 Elm Rd #4":            {"7", "Elm Rd", "#4"},
		"Flat 2, 10 High Street": {"10", "High Street", "Flat 2"},
		"Main Street":            {"", "", ""},
		"100":                    {"", "", ""},
		"Unit 5 Main St":         {"", "", ""},
	} {
		got := SplitStreetLine(line)
		if want[0] == "" {
			if got != nil {
				t.Errorf("%q: %+v", line, got)
			}
			continue
		}
		if got == nil || got.BuildingNumber != want[0] || got.StreetName != want[1] || got.Unit != want[2] {
			t.Errorf("%q: %+v", line, got)
		}
	}
}

// A listing is the stored address with the same number, street and unit,
// written either way; an address without a unit is not a suite in it.
func TestSameStreetLine(t *testing.T) {
	stored := &contact.StreetAddress{BuildingNumber: "100", StreetName: "MAIN ST", Country: "US"}
	suite := &contact.StreetAddress{BuildingNumber: "100", StreetName: "MAIN ST", Unit: "STE 200", Country: "US"}

	for _, tc := range []struct {
		stored *contact.StreetAddress
		line   string
		want   bool
	}{
		{stored, "100 Main Street", true},
		{stored, "100 Main St, Suite 200", false},
		{stored, "102 Main St", false},
		{stored, "100 Elm St", false},
		{suite, "100 Main Street Suite 200", true},
		{suite, "100 Main Street Suite 300", false},
		{suite, "100 Main Street", false},
	} {
		if got := SameStreetLine(tc.stored, SplitStreetLine(tc.line), "US"); got != tc.want {
			t.Errorf("%q against %+v: %v", tc.line, tc.stored, got)
		}
	}
	if SameStreetLine(stored, nil, "US") {
		t.Error("no listing matched")
	}
}
