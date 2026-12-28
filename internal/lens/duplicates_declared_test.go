// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// A registry identifier that only an organization's own page declared for
// it is a lead, not the registry's word: the pair is still proposed, and
// the merge waits for a person. The registry's own record, alone or beside
// the page's, lets the merge be applied.
func TestAPagesIdentifierClaimNeverMergesAutomatically(t *testing.T) {
	const lei = "5493000ACMECORP00001"
	for _, tc := range []struct {
		name    string
		sources []string // of the second organization's identifier
		auto    bool
	}{
		{"the registry recorded both", []string{"GLEIF"}, true},
		{"the page declared one", []string{"SchemaOrg"}, false},
		{"the page and the registry", []string{"SchemaOrg", "GLEIF"}, true},
		{"no source is stored", nil, true},
	} {
		g := graphtest.NewOrgGraph()
		g.Org("100", "acme corporation", "", "", "")
		g.Org("101", "acme corporation", "", "", "")
		g.Ident("100", "lei", lei)
		g.Ident("101", "lei", lei)
		g.Graph.EvidenceByID = map[string][]graph.Evidence{}
		for _, l := range g.Graph.Links {
			if l.Label != "id" {
				continue
			}
			sources := []string{"GLEIF"}
			if l.FromID == "101" {
				sources = tc.sources
			}
			for _, s := range sources {
				g.Graph.EvidenceByID[l.ID] = append(g.Graph.EvidenceByID[l.ID], graph.Evidence{SourceID: s})
			}
		}

		r, err := CompareOrganizations(context.Background(), g.Graph, []string{"100"}, []string{"101"})
		if err != nil {
			t.Fatal(err)
		}
		c := findPair(r, "100", "101")
		if c == nil || c.Decision != GapPropose || !slices.Contains(dupSignalIDs(c), "shared_registry_identifier") {
			t.Fatalf("%s: the pair is not proposed on its identifier: %+v", tc.name, c)
		}
		if got := AutoMergeable(c.Signals); got != tc.auto {
			t.Errorf("%s: applied without review = %v, want %v", tc.name, got, tc.auto)
		}
	}
}
