// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/afmt"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/defectdojo"
	"github.com/owasp-amass/amass/v5/internal/export/sarif"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// fakeDojo takes a log as DefectDojo would.
type fakeDojo struct {
	reports  [][]byte
	subjects []string
}

func (f *fakeDojo) Import(_ context.Context, report []byte, subject string) (defectdojo.Result, error) {
	f.reports, f.subjects = append(f.reports, report), append(f.subjects, subject)
	return defectdojo.Result{Test: 11, NewTest: true, Counted: true, Created: 4, Active: 4}, nil
}

// amass export sarif writes a stored domain's findings as one SARIF
// 2.1.0 log, each result a case of a rule the log describes and with a
// fingerprint of its own; it goes to a file only its owner reads or to
// DefectDojo, and names no person.
func TestExportSARIF(t *testing.T) {
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	root := g.Assets["owasp.org"]
	ctx := context.Background()

	var out, errout bytes.Buffer
	d := delivery{format: export.FormatJSONL, out: &out, errout: &errout}
	if err := exportSARIF(ctx, g, catalog, root, exportRequest{operation: "export-sarif"}, d); err != nil {
		t.Fatal(err)
	}
	var log sarif.Log
	if err := json.Unmarshal(out.Bytes(), &log); err != nil {
		t.Fatalf("the log does not read: %v\n%s", err, out.String())
	}
	if log.Version != sarif.Version || len(log.Runs) != 1 || log.Results() == 0 {
		t.Fatalf("the log: version %q, %d runs, %d results", log.Version, len(log.Runs), log.Results())
	}
	run := log.Runs[0]
	if run.Tool.Driver.Name != sarif.Tool || run.Tool.Driver.Version != afmt.Version ||
		run.Properties["subject"] != "owasp.org" {
		t.Errorf("the run: %+v %v", run.Tool.Driver, run.Properties)
	}
	rules, prints := map[string]bool{}, map[string]bool{}
	for _, r := range run.Tool.Driver.Rules {
		rules[r.ID] = true
	}
	for _, r := range run.Results {
		fp := r.Fingerprints[sarif.Fingerprint]
		if !rules[r.RuleID] || r.Message.Text == "" || r.Level == "" || fp == "" || prints[fp] {
			t.Errorf("a result: %+v", r)
		}
		prints[fp] = true
	}
	if strings.Contains(out.String(), "Shared Person") {
		t.Error("a person is named in the log")
	}

	// to a file, and to DefectDojo: the same log, and what it changed
	path := filepath.Join(t.TempDir(), "findings.sarif")
	dojo := &fakeDojo{}
	out.Reset()
	d = delivery{format: "json", path: path, to: defectdojo.Name, out: &out, errout: &errout}
	if err := exportSARIF(ctx, g, catalog, root, exportRequest{operation: "export-sarif", report: dojo}, d); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var filed sarif.Log
	if err := json.Unmarshal(data, &filed); err != nil || filed.Results() != log.Results() {
		t.Errorf("the file: %d results, %v", filed.Results(), err)
	}
	if len(dojo.reports) != 1 || !bytes.Equal(dojo.reports[0], data) || dojo.subjects[0] != "owasp.org" {
		t.Errorf("%d logs sent, for %v", len(dojo.reports), dojo.subjects)
	}
	if !strings.Contains(out.String(), "to defectdojo, into a new test 11") ||
		!strings.Contains(out.String(), "4 created, 0 closed") {
		t.Errorf("printed: %q", out.String())
	}

	// no findings: nothing is sent
	out.Reset()
	errout.Reset()
	d = delivery{format: "json", to: defectdojo.Name, out: &out, errout: &errout}
	empty := sarif.Build(nil, sarif.Options{Subject: "acme.example"})
	if err := d.deliverReport(ctx, empty, "acme.example", dojo); err != nil {
		t.Fatal(err)
	}
	if len(dojo.reports) != 1 || !strings.Contains(errout.String(), "Nothing was sent to defectdojo") {
		t.Errorf("a log of nothing: %d logs sent; said %q", len(dojo.reports), errout.String())
	}
}

// A request for a log is refused when it asks for what a log is not, and
// DefectDojo takes nothing but a log.
func TestExportSARIFRequest(t *testing.T) {
	sarifTo := func(to, format string) error {
		return exportRequest{operation: "export-sarif"}.check(delivery{to: to, format: format})
	}
	for name, err := range map[string]error{
		"a log to a SIEM":         sarifTo("splunk", export.FormatJSONL),
		"a log to a TAXII server": sarifTo("taxii", export.FormatJSONL),
		"a log as CSV":            sarifTo("", export.FormatCSV),
		"a log with a mark":       exportRequest{operation: "export-sarif", tlp: "red"}.check(delivery{format: "json"}),
		"findings to DefectDojo": exportRequest{operation: "export-findings"}.check(delivery{to: defectdojo.Name,
			format: export.FormatJSONL}),
		"a bundle to DefectDojo": exportRequest{operation: "export-stix"}.check(delivery{to: defectdojo.Name,
			format: export.FormatJSONL}),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
	for name, err := range map[string]error{
		"a log":               sarifTo("", export.FormatJSONL),
		"a log as JSON":       sarifTo("", "json"),
		"a log to DefectDojo": sarifTo("DefectDojo", "json"),
	} {
		if err != nil {
			t.Errorf("%s was refused: %v", name, err)
		}
	}
}

// DefectDojo is read from the configuration and its key from the store
// or the environment, never from a flag; and what a request sends to is
// made for the export that sends there, and no other.
func TestSARIFPusher(t *testing.T) {
	cfg := config.NewConfig()
	none := func(string) (string, bool) { return "", false }
	if _, err := sarifPusher(cfg, nil, none, nil); err == nil ||
		!strings.Contains(err.Error(), "options.export.defectdojo lacks url, product, engagement") {
		t.Errorf("no settings: %v", err)
	}
	cfg.Options[config.ExportOption] = map[string]interface{}{
		"defectdojo": map[string]interface{}{"url": "https://dojo.acme.example", "product": "Attack Surface",
			"engagement": "Amass"},
		"taxii": map[string]interface{}{"url": "https://taxii.acme.example/taxii2/root/", "collection": "c1"},
	}
	if _, err := sarifPusher(cfg, nil, none, nil); err == nil ||
		!strings.Contains(err.Error(), "amass secrets set -set export DefectDojo apikey") {
		t.Errorf("no key: %v", err)
	}
	environ := []string{"AMASS_SECRET_DEFECTDOJO_APIKEY=k", "AMASS_SECRET_TAXII_APIKEY=t"}
	if _, err := sarifPusher(cfg, nil, none, environ); err != nil {
		t.Errorf("a key in the environment: %v", err)
	}

	for _, c := range []struct {
		operation, to        string
		report, push, sender bool
	}{
		{"export-sarif", "defectdojo", true, false, false},
		{"export-sarif", "DefectDojo", true, false, false},
		{"export-stix", "taxii", false, true, false},
		{"export-sarif", "", false, false, false},
		// pairings the request's check refuses make nothing
		{"export-sarif", "taxii", false, false, false},
		{"export-stix", "defectdojo", false, false, false},
		{"export-findings", "defectdojo", false, false, false},
		{"export-sarif", "splunk", false, false, false},
	} {
		req, d := exportRequest{operation: c.operation}, delivery{to: c.to, format: export.FormatJSONL}
		if err := connectExport(&req, &d, cfg, nil, none, environ); err != nil {
			t.Errorf("%s -to %q: %v", c.operation, c.to, err)
			continue
		}
		if (req.report != nil) != c.report || (req.push != nil) != c.push || (d.send != nil) != c.sender {
			t.Errorf("%s -to %q made a report pusher %v, a bundle pusher %v, a sender %v", c.operation, c.to,
				req.report != nil, req.push != nil, d.send != nil)
		}
	}
	// records still go to the system -to names, which must be set up
	req, d := exportRequest{operation: "export-findings"}, delivery{to: "splunk", format: export.FormatJSONL}
	if err := connectExport(&req, &d, cfg, nil, none, environ); err == nil ||
		!strings.Contains(err.Error(), "options.export.splunk lacks url") {
		t.Errorf("findings to a SIEM that is not set up: %v", err)
	}
}
