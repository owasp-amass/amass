// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// A network a CDN publishes in its range feed (Netblock --provider-->
// Organization) is the CDN's, though no registration is stored for it: it
// is not the family's, and the CDN is not a member.
func TestFamilyNetworkFromTheProviderFeed(t *testing.T) {
	g := servedFamily("Cloudflare, Inc.")
	// the same network with no registration stored, only the feed's word
	var links []graph.Relation
	for _, l := range g.Links {
		if l.FromID != "nb" || l.Label != "registration" {
			links = append(links, l)
		}
	}
	g.Links = append(links, graph.Relation{ID: "feed", FromID: "nb", ToID: "host", Label: "provider",
		Type: "SimpleRelation"})

	r, err := FindOrganizationFamily(context.Background(), g, g.Assets["acme.example"])
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range r.Members {
		if m.Organization.ID == "host" {
			t.Errorf("the CDN is a member: %+v", m)
		}
	}
	found := false
	for _, n := range r.Networks {
		if n.CIDR == "203.0.113.0/24" {
			found = true
			if n.Dedicated || n.HolderID != "host" {
				t.Errorf("network = %+v, want the CDN's, not the family's", n)
			}
		}
	}
	if !found {
		t.Errorf("networks = %+v", r.Networks)
	}
}
