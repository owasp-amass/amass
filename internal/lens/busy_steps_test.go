// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"testing"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/graphtest"
)

// The relations of a netblock with many addresses are worked out once in a
// run, however many of its services ask who runs it: done anew for each,
// the ownership search of a large organization took a minute.
func TestStepsOfABusyAssetAreWorkedOutOnce(t *testing.T) {
	g := graphtest.FakeGraph{Assets: map[string]graph.Asset{}}
	add := func(id, typ, field string) graph.Asset {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: map[string]any{field: id}}
		return g.Assets[id]
	}
	busy, quiet := add("198.51.100.0/24", "Netblock", "cidr"), add("203.0.113.0/24", "Netblock", "cidr")
	for i := range busySteps {
		ip := fmt.Sprintf("198.51.100.%d", i)
		add(ip, "IPAddress", "address")
		g.Links = append(g.Links, graph.Relation{ID: "c-" + ip, FromID: busy.ID, ToID: ip, Label: "contains",
			Type: "SimpleRelation"})
	}
	add("203.0.113.1", "IPAddress", "address")
	g.Links = append(g.Links, graph.Relation{ID: "c-quiet", FromID: quiet.ID, ToID: "203.0.113.1", Label: "contains",
		Type: "SimpleRelation"})

	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	w := newLensWalker(t.Context(), g, g, graph.MeaningsOf(catalog), catalog.Relations(), busy, &ThirdPartyReport{})
	for _, c := range []struct {
		asset graph.Asset
		n     int
		kept  bool
	}{{busy, busySteps, true}, {quiet, 1, false}} {
		first, err := w.steps(c.asset)
		if err != nil || len(first) != c.n {
			t.Fatalf("%s has %d steps, want %d, %v", c.asset.ID, len(first), c.n, err)
		}
		again, _ := w.steps(c.asset)
		if kept := &first[0] == &again[0]; kept != c.kept {
			t.Errorf("the %d steps of %s were kept: %t", c.n, c.asset.ID, kept)
		}
	}
}
