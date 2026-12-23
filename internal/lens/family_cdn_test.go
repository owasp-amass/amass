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

// servedFamily is a domain whose names all resolve into one netblock, held
// by an organization of the given name, with nothing else tying any
// organization to the domain.
func servedFamily(holder string) graphtest.FakeGraph {
	g := graphtest.NewOrgGraph()
	a := func(id, typ string, content map[string]any) {
		g.Graph.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: content}
	}

	a("acme.example", "FQDN", map[string]any{"name": "acme.example"})
	a("nb", "Netblock", map[string]any{"cidr": "203.0.113.0/24"})
	a("ipnet", "IPNetRecord", map[string]any{"name": "HOSTING-NET"})
	a("cr-host", "ContactRecord", nil)
	g.Org("host", holder, "", "", "")
	g.Link("nb", "ipnet", "registration")
	g.Link("ipnet", "cr-host", "registrant_contact")
	g.Link("cr-host", "host", "organization")
	// more names than the family rules need to classify a network
	// (min_hosted_names)
	for i := 0; i < 8; i++ {
		name, ip := fmt.Sprintf("www%d.acme.example", i), fmt.Sprintf("203.0.113.%d", i+10)
		a(name, "FQDN", map[string]any{"name": name})
		a(ip, "IPAddress", map[string]any{"address": ip})
		g.Link("acme.example", name, "node")
		g.Graph.Links = append(g.Graph.Links, graph.Relation{ID: "dns-" + name, FromID: name, ToID: ip,
			Label: "dns_record", Type: "BasicDNSRelation",
			Content: map[string]any{"header": map[string]any{"rr_type": 1}}})
		g.Link("nb", ip, "contains")
	}
	return g.Graph
}

// A network that only serves the domain's names makes its holder the
// domain's institution, unless the holder is a cloud or CDN provider, whose
// networks serve its customers: then the provider is not in the family and
// its network is not the family's.
func TestFamilyLeavesOutTheCDN(t *testing.T) {
	for _, tc := range []struct {
		holder string
		member bool
	}{
		{"acme hosting cooperative", true},
		{"Cloudflare, Inc.", false},
	} {
		g := servedFamily(tc.holder)
		r, err := FindOrganizationFamily(context.Background(), g, g.Assets["acme.example"])
		if err != nil {
			t.Fatal(err)
		}
		member := false
		for _, m := range r.Members {
			if m.Organization.ID == "host" {
				member = true
			}
		}
		if member != tc.member || (r.Main != nil && r.Main.ID == "host") != tc.member {
			t.Errorf("%s: member %v, main %+v, want member %v", tc.holder, member, r.Main, tc.member)
		}
		for _, n := range r.Networks {
			if n.CIDR == "203.0.113.0/24" && n.Dedicated != tc.member {
				t.Errorf("%s: network dedicated %v, want %v", tc.holder, n.Dedicated, tc.member)
			}
		}
	}
}
