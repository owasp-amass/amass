// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"context"
	"testing"

	oamgen "github.com/owasp-amass/open-asset-model/general"
)

func TestMergerFilingsAreLatestFirst(t *testing.T) {
	g := propertyGraph{props: []*oamgen.SimpleProperty{
		property(t, MergerFilingProperty, MergerFiling{Form: "SC TO-T", Date: "2026-03-01", Accession: "a"}),
		property(t, MergerFilingProperty, MergerFiling{Form: "DEFM14A", Date: "2026-10-05", Accession: "b"}),
		property(t, MergerFilingProperty, MergerFiling{Form: "S-4"}),
	}}
	got, err := MergerFilings(context.Background(), g, "1")
	if err != nil || len(got) != 2 || got[0].Form != "DEFM14A" || got[1].Form != "SC TO-T" {
		t.Errorf("filings = %+v, %v", got, err)
	}
}
