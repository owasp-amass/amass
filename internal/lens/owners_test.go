// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// Each asset's owner is found with the relationships that lead to it; an
// organization owns itself, and a registration privacy service is marked as
// standing in for the registrant.
func TestOwnersOf(t *testing.T) {
	g := ownerTestGraph()
	g.Assets["proxy"] = graph.Asset{ID: "proxy", Type: "Organization", Key: "proxy",
		Content: map[string]any{"name": "Contact Privacy Inc. Customer 0123"}}
	g.Assets["lone"] = graph.Asset{ID: "lone", Type: "FQDN", Key: "lone.example",
		Content: map[string]any{"name": "lone.example"}}
	g.Assets["cr2"] = graph.Asset{ID: "cr2", Type: "ContactRecord", Key: "cr2",
		Content: map[string]any{"discovered_at": "whois"}}
	g.Links = append(g.Links, graph.Relation{ID: "cr2-organization-proxy", FromID: "cr2", ToID: "proxy",
		Label: "organization", Type: "SimpleRelation"})
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}

	got, err := OwnersOf(context.Background(), g, catalog,
		[]graph.Asset{g.Assets["ip1"], g.Assets["acme"], g.Assets["lone"], g.Assets["cr2"]}, LensLimits{})
	if err != nil {
		t.Fatal(err)
	}

	ip := got["ip1"]
	if len(ip.Owners) != 1 || ip.Owners[0].Org.ID != "acme" || ip.Owners[0].StandIn || ip.Undetermined {
		t.Fatalf("ip1 = %+v, want acme", ip)
	}
	if p := ip.Owners[0].Path; len(p) != 4 || (p[0].ToID != "ip1" && p[0].FromID != "ip1") || p[3].ToID != "acme" {
		t.Errorf("ip1's path = %+v, want the four relationships to acme", p)
	}
	if !got["acme"].Self || len(got["acme"].Owners) != 0 {
		t.Errorf("acme = %+v, want its own owner", got["acme"])
	}
	if o := got["lone"]; len(o.Owners) != 0 || o.Undetermined {
		t.Errorf("lone = %+v, want no owner", o)
	}
	if o := got["cr2"]; len(o.Owners) != 1 || !o.Owners[0].StandIn {
		t.Errorf("cr2 = %+v, want the privacy service, marked", o)
	}

	if got, err := OwnersOf(context.Background(), g, catalog, nil, LensLimits{}); err != nil || len(got) != 0 {
		t.Errorf("no assets: %v, %v", got, err)
	}
}
