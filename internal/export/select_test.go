// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package export

import "testing"

// The findings come most severe first, in their own order within a
// severity, and those less severe than asked for are left out.
func TestMostSevere(t *testing.T) {
	in := []Finding{{Severity: SeverityInfo, Kind: "a"}, {Severity: SeverityHigh, Kind: "b"},
		{Severity: SeverityLow, Kind: "c"}, {Severity: SeverityHigh, Kind: "d"}, {Severity: SeverityMedium, Kind: "e"}}
	kinds := func(fs []Finding) string {
		s := ""
		for _, f := range fs {
			s += f.Kind
		}
		return s
	}
	for least, want := range map[string]string{"": "bdeca", "info": "bdeca", " Medium ": "bde", "high": "bd"} {
		got, err := MostSevere(in, least)
		if err != nil || kinds(got) != want {
			t.Errorf("at least %q: %s, %v; want %s", least, kinds(got), err, want)
		}
	}
	if _, err := MostSevere(in, "critical"); err == nil {
		t.Error("a severity findings do not have was accepted")
	}
	if kinds(in) != "abcde" {
		t.Error("the findings given were reordered")
	}
}
