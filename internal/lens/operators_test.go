// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"fmt"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// An organization that operates networks another organization registered
// is reported with it, when enough of the networks agree and the two are
// not linked already.
func TestFindOperatorParents(t *testing.T) {
	g := graphtest.NewOrgGraph()
	g.Org("parent", "acme holdings", "acme holdings inc", "US-DE", "1000001")
	g.Contact("parent", "cr-acme", "")
	g.Org("cloud", "acme cloud", "", "", "")
	g.Org("other", "utica hosting", "", "", "")
	g.Contact("other", "cr-utica", "")
	g.Org("linked", "acme edge", "", "", "")
	g.Link("parent", "linked", "subsidiary")
	g.Org("few", "sunyit cdn", "", "", "")
	// a provider's bare record beside its own registry record: a merge
	g.Org("edge-reg", "utica edge", "utica edge inc", "US-NY", "2000002")
	g.Contact("edge-reg", "cr-edge", "")
	g.Org("edge-op", "utica edge", "", "", "")

	block := func(n int, operator, contact string) {
		id, rec := fmt.Sprintf("nb%d", n), fmt.Sprintf("rec%d", n)
		g.Graph.Assets[id] = graph.Asset{ID: id, Type: "Netblock", Key: id,
			Content: map[string]any{"cidr": fmt.Sprintf("198.51.%d.0/24", n), "type": "IPv4"}}
		g.Graph.Assets[rec] = graph.Asset{ID: rec, Type: "IPNetRecord", Key: rec}
		g.Link(id, operator, "provider")
		g.Link(id, rec, "registration")
		g.Link(rec, contact, "registrant_contact")
	}
	// the cloud's networks: four registered to the parent, one to another
	for n := 1; n <= 4; n++ {
		block(n, "cloud", "cr-acme")
	}
	block(5, "cloud", "cr-utica")
	// already a subsidiary of the parent
	for n := 10; n <= 13; n++ {
		block(n, "linked", "cr-acme")
	}
	for n := 30; n <= 32; n++ {
		block(n, "edge-op", "cr-edge")
	}
	// too few networks to tell
	block(20, "few", "cr-acme")
	block(21, "few", "cr-acme")

	got, err := FindOperatorParents(context.Background(), g.Graph)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Operator.ID != "cloud" || got[0].Registrant.ID != "parent" || got[0].Count != 4 ||
		got[0].Read != 5 || len(got[0].Networks) != 4 || got[0].Networks[0] != "198.51.1.0/24" {
		t.Fatalf("operators and parents: %+v", got)
	}
}
