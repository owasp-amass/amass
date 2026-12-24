// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/aim"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/engagement"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// amass export navigator writes a domain's findings as a layer of the
// ATT&CK Navigator, and with a scope only the findings about hosts the
// scope allows.
func TestExportNavigator(t *testing.T) {
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	root := g.Assets["owasp.org"]
	type layer struct {
		Name     string `json:"name"`
		Domain   string `json:"domain"`
		Versions struct {
			Layer string `json:"layer"`
		} `json:"versions"`
		Techniques []struct {
			ID     string  `json:"techniqueID"`
			Score  float64 `json:"score"`
			Tactic *string `json:"tactic"`
		} `json:"techniques"`
	}
	run := func(req exportRequest) (layer, string) {
		t.Helper()
		var out, errout bytes.Buffer
		d := delivery{format: export.FormatJSONL, out: &out, errout: &errout}
		if err := exportNavigator(context.Background(), g, catalog, root, req, d); err != nil {
			t.Fatal(err)
		}
		var l layer
		if err := json.Unmarshal(out.Bytes(), &l); err != nil {
			t.Fatalf("%v:\n%s", err, out.String())
		}
		return l, errout.String()
	}

	all, said := run(exportRequest{operation: "export-navigator"})
	if all.Name != "OWASP Amass: owasp.org" || all.Domain != "enterprise-attack" || all.Versions.Layer != "4.5" ||
		all.Techniques == nil || !strings.Contains(said, "ATT&CK Navigator layer for owasp.org: techniques ") ||
		strings.Contains(said, "Held to the scope") {
		t.Errorf("the layer: %+v, said %q", all, said)
	}
	for _, tech := range all.Techniques {
		if !strings.HasPrefix(tech.ID, "T") || strings.HasPrefix(tech.ID, "TA") || tech.Score < 1 || tech.Score > 4 ||
			tech.Tactic != nil {
			t.Errorf("an entry: %+v", tech)
		}
	}

	// a scope that names another party's domain alone: what is about a
	// host of this subject is left out
	scope, err := engagement.Parse([]byte("name: Q1 external test\nin:\n  - utica.edu\n"), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	held, said := run(exportRequest{operation: "export-navigator", scope: scope})
	if len(held.Techniques) > len(all.Techniques) || !strings.Contains(said, "Held to the scope of Q1 external test") {
		t.Errorf("the layer in scope: %+v, said %q", held, said)
	}
	findings, left, _, err := aim.ScopedFindings(context.Background(), g, catalog, root, aim.Request{Scope: scope})
	if err != nil {
		t.Fatal(err)
	}
	everything, _, err := aim.Findings(context.Background(), g, catalog, root, lens.LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	dropped := 0
	for _, l := range left {
		dropped += l.Count
	}
	if len(findings)+dropped != len(everything) {
		t.Errorf("%d findings kept and %d left out of %d", len(findings), dropped, len(everything))
	}
	named := export.Identify(root.Type, "owasp.org", findings)
	for i, f := range findings {
		if host := export.HostOf(named[i], f); host != "" {
			t.Errorf("a finding about %s was kept: %+v", host, f)
		}
	}
}

// A Navigator layer is held to a scope like the other exports that aim
// tools, is sent nowhere, and takes neither -include nor -held-only.
func TestExportNavigatorRequest(t *testing.T) {
	layer := func(req exportRequest, d delivery) error {
		req.operation = "export-navigator"
		if d.format == "" {
			d.format = export.FormatJSONL
		}
		return req.check(d)
	}
	for name, err := range map[string]error{
		"a layer of names":         layer(exportRequest{include: "names"}, delivery{}),
		"a layer of its own":       layer(exportRequest{own: true}, delivery{}),
		"a layer sent to a server": layer(exportRequest{}, delivery{to: "taxii"}),
		"a layer as CSV":           layer(exportRequest{}, delivery{format: export.FormatCSV}),
		"a layer with a mark":      layer(exportRequest{tlp: "amber"}, delivery{}),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
	for name, err := range map[string]error{
		"a layer":                 layer(exportRequest{}, delivery{}),
		"a layer held to a scope": layer(exportRequest{scopePath: "scope.yaml"}, delivery{path: "layer.json"}),
	} {
		if err != nil {
			t.Errorf("%s was refused: %v", name, err)
		}
	}
	if !aimedOps["export-navigator"] {
		t.Error("a layer is not held to the scope file")
	}
}
