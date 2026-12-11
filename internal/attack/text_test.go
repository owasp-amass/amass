// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attack

import (
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

func fixtureReport(t *testing.T) Report {
	t.Helper()
	c, err := Rules()
	if err != nil {
		t.Fatal(err)
	}
	findings := fixtureFindings()
	steps, paths, fixes := Chain(c, findings)
	return Report{Root: graph.Asset{ID: "d", Type: "FQDN", Content: map[string]any{"name": "acme.example"}},
		Steps: steps, Paths: paths, Fixes: fixes, Findings: findings, States: c.States, Outcomes: c.Outcomes,
		Lenses: []LensRun{{Lens: "email", Findings: 1}, {Lens: "vulnerable", Error: "no vulnerability data"},
			{Lens: "exposure", Truncated: true}}}
}

// The text report lists the paths most likely first, each step with its
// techniques and fix, then the fixes that break the most, and says which
// lenses it could not read.
func TestFormatReport(t *testing.T) {
	r := fixtureReport(t)
	text := FormatReport(r, 0)
	for _, want := range []string{"Attack paths of acme.example", "A plan only", "1. [high]", "T1566 Phishing",
		"Fix: ", "Fixes that break the most paths:", "Lenses not read: vulnerable (no vulnerability data)",
		"stopped early (their findings are partial): exposure", "-path <number>", "40 people and mailboxes"} {
		if !strings.Contains(text, want) {
			t.Errorf("the report lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "Rests on:") {
		t.Error("the listing gives a path in full")
	}

	// one path in full
	var full string
	for i, p := range r.Paths {
		if len(r.Steps[p.Steps[0]].Targets) > 0 {
			full = FormatReport(r, i+1)
			break
		}
	}
	for _, want := range []string{"Rests on:", "Can be wrong:"} {
		if !strings.Contains(full, want) {
			t.Errorf("a full path lacks %q:\n%s", want, full)
		}
	}
	if text := FormatReport(r, 99); !strings.Contains(text, "-path is 1 to") {
		t.Errorf("a missing path = %s", text)
	}
	if text := FormatReport(Report{Root: r.Root}, 0); !strings.Contains(text, "No attack paths") {
		t.Errorf("no paths = %s", text)
	}
}
