// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package explore

import (
	"context"
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// A page's details carry the components its status page reports and the
// subprocessors its list names; the organization a list names carries the
// page; an asset that declares nothing carries none.
func TestDetailCarriesDeclarations(t *testing.T) {
	ctx := context.Background()
	g := exploreGraph()
	g.Assets["status"] = graph.Asset{ID: "status", Type: "URL", Key: "status",
		Content: map[string]any{"url": "https://status.acme.example/"}}
	g.EvidenceByID["status"] = []graph.Evidence{graphtest.SimpleProp(semantics.StatusComponentProperty, "Sign-in"),
		graphtest.SimpleProp(semantics.StatusComponentProperty, "API")}
	g.Assets["subs"] = graph.Asset{ID: "subs", Type: "URL", Key: "subs",
		Content: map[string]any{"url": "https://www.acme.example/legal/subprocessors"}}
	g.Assets["vendor"] = graph.Asset{ID: "vendor", Type: "Organization", Key: "vendor",
		Content: map[string]any{"name": "Example Vendor"}}
	g.Links = append(g.Links, graph.Relation{ID: "sp", FromID: "subs", ToID: "vendor",
		Label: semantics.SubprocessorRelation, Type: "SimpleRelation"})
	e := Explorer{Graph: g}

	d, err := e.Detail(ctx, "status")
	if err != nil {
		t.Fatal(err)
	}
	if d.Declared == nil || !slices.Equal(d.Declared.StatusComponents, []string{"API", "Sign-in"}) {
		t.Errorf("status page declares %+v", d.Declared)
	}
	if d, _ = e.Detail(ctx, "subs"); d.Declared == nil || len(d.Declared.Subprocessors) != 1 ||
		d.Declared.Subprocessors[0].Label != "Example Vendor" {
		t.Errorf("subprocessor list declares %+v", d.Declared)
	}
	if d, _ = e.Detail(ctx, "vendor"); d.Declared == nil || len(d.Declared.NamedBy) != 1 ||
		d.Declared.NamedBy[0].ID != "subs" {
		t.Errorf("vendor is named by %+v", d.Declared)
	}
	if d, _ = e.Detail(ctx, "dom"); d.Declared != nil {
		t.Errorf("a domain declares %+v", d.Declared)
	}
}
