// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"slices"
	"testing"
)

// One award stored by USAspending and by a grant database is one round, the
// whole award's, with the other record as its part; the NIH budget years of
// an award USAspending does not hold all count.
func TestMergeAwards(t *testing.T) {
	r := FundingReport{Rounds: mergeAwards([]FundingRound{
		{Round: "ASST_NON_2433856_049", Amount: 4_697_075, Currency: "USD",
			Investors: []string{"national science foundation"}},
		{Round: "nsf:2433856", Amount: 4_697_075, Currency: "USD", Investors: []string{"national science foundation"}},
		{Round: "ASST_NON_R01GM125870_075", Amount: 2_583_398, Currency: "USD",
			Investors: []string{"department of health and human services"}},
		{Round: "nih:1R01GM125870-01", Amount: 567_247, Currency: "USD",
			Investors: []string{"national institute of general medical sciences"}},
		{Round: "nih:5R01GM125870-02", Amount: 567_247, Currency: "USD",
			Investors: []string{"national institute of general medical sciences"}},
		{Round: "nih:1R15ES000001-01", Amount: 100, Currency: "USD"},
		{Round: "nih:5R15ES000001-02", Amount: 200, Currency: "USD"},
		{Round: "sbir:Gadget_Study:2022", Amount: 50, Currency: "USD"},
	})}
	r.total()

	var ids []string
	for _, rd := range r.Rounds {
		ids = append(ids, rd.Round)
	}
	want := []string{"ASST_NON_2433856_049", "ASST_NON_R01GM125870_075", "nih:1R15ES000001-01",
		"nih:5R15ES000001-02", "sbir:Gadget_Study:2022"}
	if !slices.Equal(ids, want) {
		t.Fatalf("rounds = %v, want %v", ids, want)
	}
	if r.Total != 4_697_075+2_583_398+100+200+50 {
		t.Errorf("total = %v", r.Total)
	}

	nih := r.Rounds[1]
	if !slices.Equal(nih.Parts, []string{"nih:1R01GM125870-01", "nih:5R01GM125870-02"}) ||
		!slices.Equal(nih.Investors, []string{"department of health and human services",
			"national institute of general medical sciences"}) {
		t.Errorf("the NIH award = %+v", nih)
	}
	if !slices.Equal(r.Rounds[0].Parts, []string{"nsf:2433856"}) {
		t.Errorf("the NSF award's parts = %v", r.Rounds[0].Parts)
	}
}
