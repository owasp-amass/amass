// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import "testing"

func TestAwardKeys(t *testing.T) {
	a := AwardKeysCatalog()
	for id, want := range map[string]struct {
		key   string
		whole bool
	}{
		"ASST_NON_2433856_049":                           {"2433856", true},
		"nsf:2433856":                                    {"2433856", false},
		"ASST_NON_R01GM125870_075":                       {"R01GM125870", true},
		"nih:5R01GM125870-02":                            {"R01GM125870", false},
		"nih:3R01GM125870-04S1":                          {"R01GM125870", false},
		"nih:R21HG008495-03":                             {"R21HG008495", false},
		"CONT_AWD_FA875023C0517_9700_-NONE-_-NONE-":      {"FA875023C0517", true},
		"sbir:FA8750-23-C-0517":                          {"FA875023C0517", false},
		"usaspending:C-2":                                {"C2", true},
		"ASST_NON_70NANB22H015_013":                      {"70NANB22H015", true},
		"CONT_AWD_W911QX26FA048_9700_W911QX26DA003_9700": {"W911QX26FA048", true},
		"crunchbase:series-a":                            {"", false},
	} {
		key, whole := a.Key(id)
		if key != want.key || whole != want.whole {
			t.Errorf("Key(%q) = %q, %v; want %q, %v", id, key, whole, want.key, want.whole)
		}
	}
}
