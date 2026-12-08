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

// The name-token signal reads every name the organization is known by: the
// one it shows, its legal name and the names it claims, such as the one a
// merge kept; another kind of identifier is not a name.
func TestKnownNamesReadClaims(t *testing.T) {
	g := graphtest.FakeGraph{Assets: map[string]graph.Asset{
		"org": {ID: "org", Type: "Organization", Key: "acme college",
			Content: map[string]any{"name": "acme college", "legal_name": "Acme College"}},
		"n1": {ID: "n1", Type: "Identifier", Key: "org_name:Acme University",
			Content: map[string]any{"id_type": "org_name", "id": "Acme University"}},
		"n2": {ID: "n2", Type: "Identifier", Key: "lei:5493001KJTIIGC8Y1R12",
			Content: map[string]any{"id_type": "lei", "id": "5493001KJTIIGC8Y1R12"}},
	}}
	for _, id := range []string{"n1", "n2"} {
		g.Links = append(g.Links, graph.Relation{ID: "id-" + id, FromID: "org", ToID: id, Label: "id",
			Type: "SimpleRelation"})
	}
	s := &gapSearch{w: &lensWalker{ctx: context.Background(), graph: g}, owner: g.Assets["org"]}
	if got := s.knownNames(); !slices.Equal(got, []string{"acme college", "Acme University"}) {
		t.Errorf("known names %v", got)
	}
}

// aliasGraph holds a curated alias list (graph.OrganizationAliasSource).
type aliasGraph struct {
	graphtest.FakeGraph
	aliases map[string][]string
}

func (g aliasGraph) OrganizationAliases(org graph.Asset) []string { return g.aliases[org.ID] }

// A curated alias of the organization is a name it is known by, also
// through a cached graph.
func TestKnownNamesReadCuratedAliases(t *testing.T) {
	fg := graphtest.FakeGraph{Assets: map[string]graph.Asset{
		"org": {ID: "org", Type: "Organization", Key: "acme university",
			Content: map[string]any{"name": "acme university"}},
	}}
	g := aliasGraph{FakeGraph: fg, aliases: map[string][]string{"org": {"Acme College", "acme university"}}}
	for _, gr := range []graph.Graph{g, graph.Cached(g)} {
		if got := orgKnownNames(context.Background(), gr, fg.Assets["org"]); !slices.Equal(got,
			[]string{"acme university", "Acme College"}) {
			t.Errorf("known names %v", got)
		}
	}
	if got := graph.AliasesOf(fg, fg.Assets["org"]); got != nil {
		t.Errorf("a graph without an alias list gave %v", got)
	}
}
