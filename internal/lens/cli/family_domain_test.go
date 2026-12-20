// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// The family lens starts from an organization's website's domain; an
// organization with none, or with websites on several domains, is asked
// for -d.
func TestFamilyDomainOfAnOrganization(t *testing.T) {
	ctx := context.Background()
	g := graphtest.DeclaredFixture()

	if _, err := familyDomain(ctx, g, "", "OWASP Foundation"); err == nil ||
		!strings.Contains(err.Error(), "no stored website") {
		t.Errorf("an organization with no website: %v", err)
	}

	g.Links = append(g.Links, graph.Relation{ID: "site", FromID: "owasp", ToID: "home", Label: "website",
		Type: "SimpleRelation"})
	if d, err := familyDomain(ctx, g, "", "OWASP Foundation"); err != nil || d != "owasp.org" {
		t.Errorf("family domain = %q, %v", d, err)
	}
	if d, err := familyDomain(ctx, g, "utica.edu", ""); err != nil || d != "utica.edu" {
		t.Errorf("a domain given = %q, %v", d, err)
	}
	if _, err := familyDomain(ctx, g, "owasp.org", "OWASP Foundation"); err == nil {
		t.Error("both -d and -org were taken")
	}

	g.Links = append(g.Links, graph.Relation{ID: "site2", FromID: "owasp", ToID: "www.utica.edu", Label: "website",
		Type: "SimpleRelation"})
	if _, err := familyDomain(ctx, g, "", "OWASP Foundation"); err == nil ||
		!strings.Contains(err.Error(), "owasp.org, utica.edu") {
		t.Errorf("websites on two domains: %v", err)
	}
}

// The vendors lens takes an organization as well as a domain.
func TestVendorsOfAnOrganization(t *testing.T) {
	ctx := context.Background()
	g := graphtest.DeclaredFixture()
	var out strings.Builder
	if err := listVendors(ctx, g, "", "OWASP Foundation", lens.LensLimits{}, "", false, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Acme Cloud Inc: named on 1 page(s)") {
		t.Errorf("vendors of the organization:\n%s", out.String())
	}
	if err := listVendors(ctx, g, "", "", lens.LensLimits{}, "", false, &out); err == nil {
		t.Error("no subject was taken")
	}
}
