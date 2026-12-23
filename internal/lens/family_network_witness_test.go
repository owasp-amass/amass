// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// A network's holder is cited by the way from one of the domain's names to
// it: the name's address record, the netblock containing the address, the
// block's registration and the contact naming the holder; or, for a block a
// provider's range feed publishes, the feed's edge.
func TestFamilyNetworkHolderIsCited(t *testing.T) {
	feed := servedFamily("Cloudflare, Inc.")
	var links []graph.Relation
	for _, l := range feed.Links {
		if l.FromID != "nb" || l.Label != "registration" {
			links = append(links, l)
		}
	}
	feed.Links = append(links, graph.Relation{ID: "feed", FromID: "nb", ToID: "host", Label: "provider",
		Type: "SimpleRelation"})

	for name, tc := range map[string]struct {
		g    graph.Graph
		want []string
	}{
		"registered": {servedFamily("acme hosting cooperative"),
			[]string{"dns_record", "contains", "registration", "registrant_contact", "organization"}},
		"feed": {feed, []string{"dns_record", "contains", "provider"}},
	} {
		root, _ := tc.g.GetAsset(context.Background(), "acme.example")
		r, err := FindOrganizationFamily(context.Background(), tc.g, root)
		if err != nil {
			t.Fatal(err)
		}

		// the chain ending at the holder, in order from the name
		var chain []string
		for _, w := range r.Witnesses() {
			chain = append(chain, w.Label)
			if w.ToID == "host" {
				break
			}
		}
		if len(chain) < len(tc.want) {
			t.Fatalf("%s: holder not cited: %+v", name, r.Witnesses())
		}
		chain = chain[len(chain)-len(tc.want):]
		for i, l := range tc.want {
			if chain[i] != l {
				t.Errorf("%s: chain %v, want %v", name, chain, tc.want)
				break
			}
		}
		// the edges join up: each starts or ends where the one before did
		ws := r.Witnesses()
		for i := 1; i < len(ws) && ws[i-1].ToID != "host"; i++ {
			a, b := ws[i-1], ws[i]
			if a.ToID != b.FromID && a.ToID != b.ToID && a.FromID != b.FromID {
				t.Errorf("%s: %s and %s do not meet", name, a.Label, b.Label)
			}
		}
	}
}
