// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// The organizations an organization's own subprocessor list names are
// listed apart, as vendors it declares, with the page that names each.
func TestDeclaredSubprocessorVendors(t *testing.T) {
	g := graphtest.VendorFixture()
	const page = "https://www.owasp.org/legal/subprocessors"
	g.Assets["sp-page"] = graph.Asset{ID: "sp-page", Type: "URL", Key: page, Content: map[string]any{"url": page}}
	g.Assets["acme-cloud"] = graph.Asset{ID: "acme-cloud", Type: "Organization", Key: "Acme Cloud Inc",
		Content: map[string]any{"name": "Acme Cloud Inc"}}
	g.Links = append(g.Links,
		graph.Relation{ID: "sp-domain", FromID: "sp-page", ToID: "www.owasp.org", Label: "domain", Type: "SimpleRelation"},
		graph.Relation{ID: "sp-acme", FromID: "sp-page", ToID: "acme-cloud", Label: semantics.SubprocessorRelation,
			Type: "SimpleRelation"})

	r, err := SearchThirdParties(context.Background(), g, graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		g.Assets["owasp"])
	if err != nil {
		t.Fatal(err)
	}

	declared := vendorKindOf(semantics.SubprocessorRelation)
	if declared == "" {
		t.Fatal("lens.json gives the subprocessor relation no vendor heading")
	}
	var found *VendorUse
	for i, v := range r.Vendors {
		if v.Kind == declared {
			if found != nil {
				t.Errorf("a second declared vendor: %+v", v)
			}
			found = &r.Vendors[i]
		}
	}
	if found == nil || found.Vendor != "Acme Cloud Inc" || found.VendorID != "acme-cloud" ||
		len(found.Examples) != 1 || found.Examples[0] != page {
		t.Fatalf("declared vendor = %+v; vendors %+v", found, r.Vendors)
	}

	text := ThirdPartyAnswer(r)
	for _, want := range []string{declared + ":\n", "  Acme Cloud Inc: named on 1 page(s): " + page + "\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("answer lacks %q:\n%s", want, text)
		}
	}
}

// Every vendor heading lens.json gives is for a relation the semantics
// table says names a third party.
func TestVendorKindsNameThirdPartyRelations(t *testing.T) {
	table, err := semantics.Load()
	if err != nil {
		t.Fatal(err)
	}
	third := map[string]bool{}
	for _, r := range table.Relations {
		if r.Attribution == graph.AttrThirdParty {
			third[r.Label] = true
		}
	}
	for label, kind := range loadLensRules().VendorKinds {
		if !third[label] || strings.TrimSpace(kind) == "" {
			t.Errorf("vendor_kinds %q: %q is not the heading of a third_party relation", label, kind)
		}
	}
}
