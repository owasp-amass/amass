// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"fmt"
	"testing"

	"github.com/owasp-amass/amass/v6/internal/ai"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v6/internal/viz"
)

// A view smaller than the subject's names gives, within its limit, every
// network with some of its addresses and how many more it has, and no
// address of a stored network without it.
func TestExploreInfrastructureWithinALimit(t *testing.T) {
	g := graphtest.VendorFixture()
	// one more network with many names of the organization's domain
	link := func(from, label, to, rt string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to, Label: label,
			Type: rt, Content: map[string]any{"header": map[string]any{"rr_type": 1}}})
	}
	g.Assets["nb-many"] = graph.Asset{ID: "nb-many", Type: "Netblock", Key: "2001:db8::/64",
		Content: map[string]any{"cidr": "2001:db8::/64"}}
	const many = 300
	for i := range many {
		name, addr := fmt.Sprintf("h%03d.owasp.org", i), fmt.Sprintf("2001:db8::%x", i+1)
		g.Assets[name] = graph.Asset{ID: name, Type: "FQDN", Key: name, Content: map[string]any{"name": name}}
		g.Assets[addr] = graph.Asset{ID: addr, Type: "IPAddress", Key: addr, Content: map[string]any{"address": addr}}
		link("owasp.org", "node", name, "SimpleRelation")
		link(name, "dns_record", addr, "BasicDNSRelation")
		link("nb-many", "contains", addr, "SimpleRelation")
	}
	v := &VizLinks{Runner: ai.ToolRunner{Graph: namedGraph{g}, Limits: graph.DefaultLimits(),
		Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}}

	whole, err := v.infrastructureOverlay(context.Background(), "owasp.org", 0)
	if err != nil {
		t.Fatal(err)
	}
	view, err := v.infrastructureOverlay(context.Background(), "owasp.org", 60)
	if err != nil {
		t.Fatal(err)
	}
	count := func(v infrastructureView, layer string) (n int) {
		for _, x := range v.Nodes {
			if x.Layer == layer {
				n++
			}
		}
		return n
	}
	groups := 0
	inside := map[string]bool{}
	for _, e := range view.Edges {
		if e.Label == "contains" {
			inside[e.To] = true
		}
	}
	for _, n := range view.Nodes {
		if n.More > 0 {
			groups++
		}
		if n.Layer == viz.LayerAddress && !inside[n.ID] {
			t.Errorf("%s is given without its network", n.Label)
		}
		if n.Label == "2001:db8::/64" && (n.Addresses != many || n.More < many-60 || n.More >= many) {
			t.Errorf("the network has %d addresses, %d more", n.Addresses, n.More)
		}
	}
	if len(view.Nodes)+groups > 60 || groups == 0 {
		t.Errorf("%d assets and %d groups are given for a drawing of 60", len(view.Nodes), groups)
	}
	if n := count(view, viz.LayerNetwork); n < 2 || n != count(whole, viz.LayerNetwork) {
		t.Errorf("%d networks of %d are given", n, count(whole, viz.LayerNetwork))
	}
	if whole.DrawnNames != whole.Names || view.Names != whole.Names || view.DrawnNames >= view.Names {
		t.Errorf("names: %d of %d in the whole view, %d of %d within the limit", whole.DrawnNames, whole.Names,
			view.DrawnNames, view.Names)
	}
}
