// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/engagement"
	"github.com/owasp-amass/amass/v5/internal/export/faraday"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// fakeWorkspace stands in for a Faraday workspace.
type fakeWorkspace struct {
	checked  int
	sent     []faraday.Report
	commands []string
	fail     error
}

func (w *fakeWorkspace) Label() string { return "Faraday workspace test" }

func (w *fakeWorkspace) Check(context.Context) error {
	w.checked++
	return w.fail
}

func (w *fakeWorkspace) Send(_ context.Context, r faraday.Report, _ time.Time, command string) (int, error) {
	if w.fail != nil {
		return 0, w.fail
	}
	w.sent, w.commands = append(w.sent, r), append(w.commands, command)
	return 40 + len(w.sent), nil
}

// A report is sent to a workspace only with -apply; without it the
// account and the workspace are checked and what would be sent is said.
// A report of no vulnerabilities is not sent.
func TestSendReport(t *testing.T) {
	findings := []export.Finding{
		{Lens: "exposure", Kind: "remote_access", Title: "Remote access open to the Internet", Severity: "high",
			Asset: "3389/tcp", AssetType: "Service", Via: "198.51.100.7"},
		{Lens: "mail", Kind: "no_dmarc", Title: "No DMARC policy", Severity: "medium", Asset: "acme.example",
			AssetType: "FQDN"},
		{Lens: "people", Kind: "named_staff", Title: "Staff named in public records", Severity: "info", Count: 9},
	}
	report := faraday.Build(findings, export.Identify("FQDN", "acme.example", findings))
	to := &fakeWorkspace{}
	run := func(r faraday.Report, apply bool) (string, error) {
		var out bytes.Buffer
		err := sendReport(context.Background(), to, r, "export faraday -d acme.example", apply,
			delivery{out: &out, errout: &out})
		return out.String(), err
	}
	said, err := run(report, false)
	if err != nil || to.checked != 1 || len(to.sent) != 0 ||
		!strings.Contains(said, "Would send 2 vulnerabilities on 2 hosts and 1 services to Faraday workspace test") ||
		!strings.Contains(said, "Nothing was changed: add -apply") {
		t.Errorf("a preview: %v, checked %d, sent %d, said %q", err, to.checked, len(to.sent), said)
	}
	said, err = run(report, true)
	if err != nil || len(to.sent) != 1 || to.commands[0] != "export faraday -d acme.example" ||
		!strings.Contains(said, "Sent 2 vulnerabilities on 2 hosts and 1 services to Faraday workspace test, as its "+
			"command 41") || strings.Contains(said, "Nothing was changed") {
		t.Errorf("with -apply: %v, sent %d, said %q", err, len(to.sent), said)
	}
	for _, apply := range []bool{false, true} {
		said, err = run(faraday.Report{NoHost: 3}, apply)
		if err != nil || len(to.sent) != 1 || to.checked != 1 || !strings.Contains(said, "Nothing to send") {
			t.Errorf("no vulnerabilities, apply %v: %v, sent %d, said %q", apply, err, len(to.sent), said)
		}
	}
	to.fail = errors.New("faraday.example has no workspace test that this account can use")
	for _, apply := range []bool{false, true} {
		if _, err := run(report, apply); err == nil || !strings.Contains(err.Error(), "has no workspace") {
			t.Errorf("a workspace that is not there, apply %v: %v", apply, err)
		}
	}
	if len(to.sent) != 1 || !knownReport(faraday.Name) {
		t.Errorf("%d reports sent", len(to.sent))
	}
}

// amass export faraday writes a domain's findings as the CSV Faraday
// imports, a row for each vulnerability on its host, without naming a
// person; with -min-severity only the more severe, with a scope only
// what it allows, and with a workspace it sends them.
func TestExportFaraday(t *testing.T) {
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	root := g.Assets["owasp.org"]
	run := func(req exportRequest) ([][]string, string, string) {
		t.Helper()
		req.operation, req.domain = "export-faraday", "owasp.org"
		var out, errout bytes.Buffer
		d := delivery{format: export.FormatJSONL, out: &out, errout: &errout}
		if req.workspace != nil {
			d.to = faraday.Name
		}
		if err := exportFaraday(context.Background(), g, catalog, root, req, d); err != nil {
			t.Fatal(err)
		}
		var rows [][]string
		if req.workspace == nil {
			var err error
			if rows, err = csv.NewReader(bytes.NewReader(out.Bytes())).ReadAll(); err != nil || len(rows) == 0 {
				t.Fatalf("%v:\n%s", err, out.String())
			}
		}
		return rows, out.String(), errout.String()
	}
	all, text, said := run(exportRequest{})
	if len(all) < 2 || all[0][0] != "target" || !strings.Contains(said, "Faraday CSV for owasp.org: hosts ") ||
		strings.Contains(text, "Shared Person") {
		t.Fatalf("%d rows, said %q", len(all), said)
	}
	col := map[string]int{}
	for i, name := range all[0] {
		col[name] = i
	}
	for _, row := range all[1:] {
		if row[col["target"]] == "" || row[col["name"]] == "" || row[col["desc"]] == "" ||
			row[col["confirmed"]] != "False" || row[col["status"]] != "open" ||
			!strings.HasPrefix(row[col["external_id"]], "amass-") || (row[col["port"]] == "") != (row[col["protocol"]] == "") {
			t.Errorf("the row %v", row)
		}
	}
	high, _, _ := run(exportRequest{minSeverity: "high"})
	if len(high) > len(all) {
		t.Errorf("%d rows at high, of %d", len(high), len(all))
	}
	for _, row := range high[1:] {
		if row[col["severity"]] != "high" {
			t.Errorf("a row at high that is %s: %v", row[col["severity"]], row)
		}
	}
	scope, err := engagement.Parse([]byte("name: Q1 external test\nout:\n  - portal.owasp.org\n"), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	held, _, said := run(exportRequest{scope: scope})
	if len(held) > len(all) || !strings.Contains(said, "Held to the scope of Q1 external test") {
		t.Errorf("%d rows in scope of %d, said %q", len(held), len(all), said)
	}
	for _, row := range held[1:] {
		if row[col["target"]] == "portal.owasp.org" {
			t.Errorf("a row about a host the scope puts out: %v", row)
		}
	}

	to := &fakeWorkspace{}
	_, did, _ := run(exportRequest{workspace: to})
	if to.checked != 1 || len(to.sent) != 0 || !strings.Contains(did, "Would send ") {
		t.Errorf("a preview: checked %d, sent %d, did %q", to.checked, len(to.sent), did)
	}
	_, did, _ = run(exportRequest{workspace: to, apply: true})
	if len(to.sent) != 1 || !strings.Contains(did, "Sent ") || to.commands[0] != "export faraday -d owasp.org" {
		t.Fatalf("with -apply: sent %d, did %q", len(to.sent), did)
	}
	if _, _, vulnerabilities := to.sent[0].Counts(); vulnerabilities != len(all)-1 {
		t.Errorf("%d vulnerabilities sent, and %d rows written", vulnerabilities, len(all)-1)
	}
}

// The findings for Faraday go to a file, to standard output or into a
// Faraday workspace, and nowhere else.
func TestExportFaradayRequest(t *testing.T) {
	check := func(operation string, req exportRequest, d delivery) error {
		req.operation = operation
		if d.format == "" {
			d.format = export.FormatJSONL
		}
		return req.check(d)
	}
	for name, err := range map[string]error{
		"sent to SysReptor":      check("export-faraday", exportRequest{}, delivery{to: "sysreptor"}),
		"SysReptor's sent to it": check("export-sysreptor", exportRequest{}, delivery{to: "faraday"}),
		"other records into it":  check("export-findings", exportRequest{}, delivery{to: "faraday"}),
		"written and sent":       check("export-faraday", exportRequest{}, delivery{to: "faraday", path: "f.csv"}),
		"applied to nothing":     check("export-faraday", exportRequest{apply: true}, delivery{}),
		"narrowed by kind":       check("export-faraday", exportRequest{include: "names"}, delivery{}),
		"its own addresses":      check("export-faraday", exportRequest{own: true}, delivery{}),
		"a severity that is not": check("export-faraday", exportRequest{minSeverity: "urgent"}, delivery{}),
		"in another format":      check("export-faraday", exportRequest{}, delivery{format: export.FormatCSV}),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
	for name, err := range map[string]error{
		"to standard output":    check("export-faraday", exportRequest{}, delivery{}),
		"to a file, in a scope": check("export-faraday", exportRequest{minSeverity: "medium", scopePath: "scope.yaml"}, delivery{path: "f.csv"}),
		"a preview":             check("export-faraday", exportRequest{}, delivery{to: "faraday"}),
		"sent":                  check("export-faraday", exportRequest{apply: true, minSeverity: "low"}, delivery{to: "Faraday"}),
	} {
		if err != nil {
			t.Errorf("%s was refused: %v", name, err)
		}
	}
}
