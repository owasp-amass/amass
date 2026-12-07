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

// A domain admitted for an organization in the roots joins its footprint;
// one that is not admitted, or is not stored, does not.
func TestAdmittedDomainsJoinTheFootprint(t *testing.T) {
	fg := ownerTestGraph()
	for _, d := range []string{"acme.com", "acme.net"} {
		fg.Assets[d] = graph.Asset{ID: d, Type: "FQDN", Key: d, Content: map[string]any{"name": d}}
	}
	g := namedGraph{fg}
	admitted := func(ids []string) []string {
		if slices.Contains(ids, "acme") {
			return []string{"acme.com", "missing.acme.com"}
		}
		return nil
	}

	footprint := func(ctx context.Context) map[string]graph.Asset {
		catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
		w := newLensWalker(ctx, g, g, graph.MeaningsOf(catalog), catalog.Relations(), fg.Assets["ip1"],
			&ThirdPartyReport{FootprintTypes: map[string]int{}})
		owned, _, err := w.controlledFootprint([]graph.Asset{fg.Assets["ip1"], fg.Assets["acme"]})
		if err != nil {
			t.Fatal(err)
		}
		return owned
	}

	owned := footprint(WithAdmitted(context.Background(), admitted))
	if _, ok := owned["acme.com"]; !ok {
		t.Error("the admitted domain is not in the footprint")
	}
	if _, ok := owned["acme.net"]; ok {
		t.Error("a domain not admitted is in the footprint")
	}
	if _, ok := footprint(context.Background())["acme.com"]; ok {
		t.Error("a domain is admitted without a source of admissions")
	}
}
