// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/engagement"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// amass export wordlist writes the labels of a domain's names, a word to
// a line, and with a scope only those of the names it allows; what it
// holds goes to the error stream.
func TestExportWordlist(t *testing.T) {
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	root := g.Assets["owasp.org"]
	run := func(req exportRequest) (map[string]bool, string) {
		t.Helper()
		req.operation = "export-wordlist"
		var out, errout bytes.Buffer
		d := delivery{format: export.FormatJSONL, out: &out, errout: &errout}
		if err := exportTargets(context.Background(), g, catalog, root, req, time.Time{}, d); err != nil {
			t.Fatal(err)
		}
		words := map[string]bool{}
		for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
			if line != "" {
				words[line] = true
			}
		}
		return words, errout.String()
	}
	words, said := run(exportRequest{})
	if !words["www"] || !words["portal"] || words["owasp"] || words["owasp.org"] ||
		!strings.Contains(said, "Wordlist for owasp.org: labels ") {
		t.Errorf("the labels: %v, said %q", words, said)
	}
	both, said := run(exportRequest{include: "labels,paths"})
	if !both["www"] || !strings.Contains(said, "labels ") || !strings.Contains(said, ", paths ") {
		t.Errorf("labels and paths: %v, said %q", both, said)
	}
	scope, err := engagement.Parse([]byte("name: Q1 external test\nout:\n  - portal.owasp.org\n"), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	held, said := run(exportRequest{scope: scope})
	if held["portal"] || !held["www"] || !strings.Contains(said, "Held to the scope of Q1 external test") {
		t.Errorf("the labels in scope: %v, said %q", held, said)
	}

	check := func(req exportRequest) error {
		req.operation = "export-wordlist"
		return req.check(delivery{format: export.FormatJSONL})
	}
	for name, err := range map[string]error{
		"a wordlist of names": check(exportRequest{include: "names"}),
		"its own words":       check(exportRequest{own: true}),
		"by severity":         check(exportRequest{minSeverity: "high"}),
		"applied":             check(exportRequest{apply: true}),
		"sent":                exportRequest{operation: "export-wordlist"}.check(delivery{format: export.FormatJSONL, to: "splunk"}),
		"as CSV":              exportRequest{operation: "export-wordlist"}.check(delivery{format: export.FormatCSV}),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
	if err := check(exportRequest{include: "paths", scopePath: "scope.yaml"}); err != nil {
		t.Errorf("paths in a scope: %v", err)
	}
}
