// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attack

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// What the organization declares of itself becomes findings: the third
// parties its subprocessor list names (which the trusted-subprocessor rule
// reads, so they are rated), its mobile apps and its status pages (which
// no rule reads, so they go out as information).
func TestGatherDeclared(t *testing.T) {
	g := graphtest.DeclaredFixture()
	var found []Finding
	var lenses []string
	gatherDeclared(context.Background(), g, graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		g.Assets["owasp"], lens.LensLimits{}, func(name string, _ bool, err error, f []Finding) {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			lenses = append(lenses, name)
			found = append(found, f...)
		})
	if !slices.Equal(lenses, []string{"vendors", "apps", "web"}) {
		t.Errorf("lenses run = %v", lenses)
	}

	byKind := map[string]Finding{}
	for _, f := range found {
		byKind[f.Kind] = f
	}
	vendors := byKind[kindDeclaredSubprocessor]
	if len(vendors.Targets) != 1 || vendors.Targets[0].Name != "Acme Cloud Inc" ||
		vendors.Targets[0].Type != "Organization" || len(vendors.Targets[0].Via) != 1 ||
		vendors.Targets[0].Via[0].Name != "https://www.owasp.org/legal/subprocessors" {
		t.Errorf("declared subprocessors = %+v", vendors)
	}
	if apps := byKind[kindMobileApp]; apps.Count != 2 || len(apps.Targets) != 2 {
		t.Errorf("apps = %+v", apps)
	}
	if pages := byKind[kindStatusPage]; len(pages.Targets) != 1 || pages.Targets[0].Name != "www.owasp.org" ||
		!strings.Contains(pages.Detail, "API, Sign-in") {
		t.Errorf("status pages = %+v", pages)
	}

	c, err := Rules()
	if err != nil {
		t.Fatal(err)
	}
	// the rules that join states are always listed; of those that read
	// findings, only the trusted-subprocessor rule reads these
	steps, _, _ := Chain(c, found)
	var read []string
	for _, s := range steps {
		if len(s.Kinds) > 0 {
			read = append(read, s.Rule)
		}
	}
	if !slices.Equal(read, []string{"trusted-subprocessor"}) {
		t.Fatalf("steps that read findings = %v", read)
	}
	severity := map[string]string{}
	for _, rec := range (Report{Root: g.Assets["owasp"], Findings: found}).ExportFindings(c, time.Now()) {
		severity[rec.Kind] = rec.Severity
		if rec.Kind == kindDeclaredSubprocessor && (rec.AssetType != "Organization" || rec.Via == "" ||
			!slices.Contains(rec.Techniques, "T1199")) {
			t.Errorf("subprocessor record = %+v", rec)
		}
	}
	if severity[kindDeclaredSubprocessor] != export.SeverityLow || severity[kindMobileApp] != export.SeverityInfo ||
		severity[kindStatusPage] != export.SeverityInfo {
		t.Errorf("severities = %v", severity)
	}
}
