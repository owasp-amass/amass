// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// A record that holds only a name, as a product's manufacturer or a
// network's provider is recorded, is proposed for merging into the one
// organization with facts of its own that holds the name, and applied with
// the other registry merges. With two such organizations of the name it
// waits.
func TestBareRecordOfOneOrganization(t *testing.T) {
	g := graphtest.NewOrgGraph()

	// a registry record and a manufacturer's bare record
	g.Org("100", "acme widgets", "acme widgets corporation", "US-WA", "600000001")
	g.Ident("100", "lei", "5493000000000000ACME")
	g.Ident("100", "org_name", "Acme Widgets Corporation")
	g.Org("101", "acme widgets", "", "", "")
	g.Ident("101", "org_name", "Acme Widgets Corporation")

	// two registry records of one name in two places, and a bare third
	g.Org("200", "utica tools", "utica tools inc", "US-NY", "300000001")
	g.Org("201", "utica tools", "utica tools ltd", "GB", "09000001")
	g.Org("202", "utica tools", "", "", "")

	// two bare records of one name
	g.Org("300", "sunyit gadgets", "", "", "")
	g.Org("301", "sunyit gadgets", "", "", "")

	r, err := FindDuplicateOrganizations(context.Background(), g.Graph)
	if err != nil {
		t.Fatal(err)
	}

	got := findPair(r, "100", "101")
	if got == nil || got.Decision != GapPropose || got.Survivor.ID != "100" ||
		!slices.Contains(dupSignalIDs(got), "bare_record_of_one_organization") || !AutoMergeable(got.Signals) {
		t.Fatalf("a bare record of one organization: %+v", got)
	}
	for _, pair := range [][2]string{{"200", "202"}, {"201", "202"}, {"300", "301"}} {
		if c := findPair(r, pair[0], pair[1]); c != nil && slices.Contains(dupSignalIDs(c), "bare_record_of_one_organization") {
			t.Errorf("%s/%s: a bare record joined although its name is not one organization's: %v", pair[0], pair[1],
				dupSignalIDs(c))
		}
	}
}
