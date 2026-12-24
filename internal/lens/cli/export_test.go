// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// amass export findings writes a stored domain's findings as JSON Lines or
// CSV, to standard output or to a file only its owner reads, and refuses a
// subject it cannot find and a format it does not write.
func TestExportFindings(t *testing.T) {
	g := graphtest.PlannedGraph{FakeGraph: graphtest.FakeGraph{Assets: map[string]graph.Asset{
		"d": {ID: "d", Type: "FQDN", Key: "acme.example", Content: map[string]any{"name": "acme.example"}},
	}}}
	ctx := context.Background()

	var out bytes.Buffer
	to := func(format, path string) delivery {
		return delivery{format: format, path: path, out: &out, errout: &out}
	}
	if err := exportFindings(ctx, g, exportRequest{domain: "acme.example"}, to(export.FormatJSONL, "")); err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if line == "" {
			continue
		}
		var rec export.Finding
		if err := json.Unmarshal([]byte(line), &rec); err != nil || rec.Schema != export.FindingSchema ||
			rec.Subject != "acme.example" || rec.Lens == "" || rec.Kind == "" || rec.Severity == "" {
			t.Errorf("record %s: %v", line, err)
		}
	}

	path := filepath.Join(t.TempDir(), "findings.csv")
	out.Reset()
	if err := exportFindings(ctx, g, exportRequest{domain: "acme.example"}, to(export.FormatCSV, path)); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Errorf("records written to a file were also printed: %s", out.String())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil || len(rows) == 0 || rows[0][0] != "schema" {
		t.Errorf("the file: %v %v", rows, err)
	}

	for name, err := range map[string]error{
		"no subject": exportFindings(ctx, g, exportRequest{domain: ""}, to(export.FormatJSONL, "")),
		"not stored": exportFindings(ctx, g, exportRequest{domain: "missing.example"}, to(export.FormatJSONL, "")),
		"text":       exportFindings(ctx, g, exportRequest{domain: "acme.example"}, to("text", "")),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
}

// fakeSender takes records as a system would, or refuses them.
type fakeSender struct {
	got []export.Record
	err error
}

func (f *fakeSender) Send(_ context.Context, findings []export.Record) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	f.got = append(f.got, findings...)
	return len(findings), nil
}

// Findings sent to a system are not printed: what is printed says how
// many it took. A file named as well is written, and a refusal is the
// command's error.
func TestExportFindingsSent(t *testing.T) {
	g := graphtest.PlannedGraph{FakeGraph: graphtest.FakeGraph{Assets: map[string]graph.Asset{
		"d": {ID: "d", Type: "FQDN", Key: "acme.example", Content: map[string]any{"name": "acme.example"}},
	}}}
	ctx := context.Background()

	var out bytes.Buffer
	send := &fakeSender{}
	path := filepath.Join(t.TempDir(), "findings.jsonl")
	d := delivery{format: export.FormatJSONL, path: path, send: send, to: "splunk", out: &out, errout: &out}
	if err := exportFindings(ctx, g, exportRequest{domain: "acme.example"}, d); err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("Sent %d findings to splunk\n", len(send.got)); out.String() != want {
		t.Errorf("printed %q, want %q", out.String(), want)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(string(data), "\n"); lines != len(send.got) {
		t.Errorf("the file has %d records and %d were sent", lines, len(send.got))
	}

	out.Reset()
	send.err = errors.New("splunk took 0 of 3 findings: refused")
	d.path = ""
	if err := exportFindings(ctx, g, exportRequest{domain: "acme.example"}, d); err == nil || out.Len() != 0 {
		t.Errorf("a refusal: %v, printed %q", err, out.String())
	}
}

// amass export changes writes each asset and relation that appeared since
// a time as a record, or sends them, and refuses a format it does not
// write.
func TestExportChanges(t *testing.T) {
	g := graphtest.VendorFixture()
	stored := time.Date(2026, 11, 5, 0, 0, 0, 0, time.UTC)
	for id, a := range g.Assets {
		a.CreatedAt, a.LastSeen = stored, stored
		g.Assets[id] = a
	}
	for i := range g.Links {
		g.Links[i].CreatedAt, g.Links[i].LastSeen = stored, stored
	}
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	root, since := g.Assets["owasp.org"], stored.AddDate(0, 0, -7)
	ctx := context.Background()

	var out, errout bytes.Buffer
	d := delivery{format: export.FormatJSONL, out: &out, errout: &errout}
	if err := exportChanges(ctx, g, catalog, root, since, lens.LensLimits{}, d); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	assets, relations := 0, 0
	for _, line := range lines {
		var rec export.Change
		if err := json.Unmarshal([]byte(line), &rec); err != nil || rec.Schema != export.ChangeSchema ||
			rec.Subject != "owasp.org" || rec.Change != export.ChangeNew || rec.Since != "2026-10-29T00:00:00Z" {
			t.Fatalf("record %s: %v", line, err)
		}
		switch {
		case rec.Object == export.ObjectAsset && rec.Asset != "" && rec.AssetID != "":
			assets++
		case rec.Object == export.ObjectRelation && rec.Relation != "" && rec.To != "":
			relations++
		}
	}
	if assets == 0 || relations == 0 {
		t.Errorf("%d assets and %d relations named in %d records", assets, relations, len(lines))
	}

	out.Reset()
	send := &fakeSender{}
	d.send, d.to = send, "elastic"
	if err := exportChanges(ctx, g, catalog, root, since, lens.LensLimits{}, d); err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("Sent %d changes to elastic\n", len(lines)); out.String() != want || len(send.got) != len(lines) {
		t.Errorf("printed %q, want %q", out.String(), want)
	}

	d.format = "text"
	if err := exportChanges(ctx, g, catalog, root, since, lens.LensLimits{}, d); err == nil {
		t.Error("a format changes are not written in was accepted")
	}
}

// The sender of the system -to names is made from the configuration's
// options.export and the export credential set, or the environment; a
// system that is not set up is refused, and says what it lacks.
func TestExportSender(t *testing.T) {
	cfg := config.NewConfig()
	none := func(string) (string, bool) { return "", false }
	if _, err := exportSender(cfg, nil, "splunk", none, nil); err == nil ||
		!strings.Contains(err.Error(), "options.export.splunk lacks url") {
		t.Errorf("no settings: %v", err)
	}
	cfg.Options[config.ExportOption] = map[string]interface{}{
		"splunk": map[string]interface{}{"url": "https://splunk.example:8088"},
	}
	if _, err := exportSender(cfg, nil, "splunk", none, nil); err == nil ||
		!strings.Contains(err.Error(), "amass secrets set -set export Splunk apikey") {
		t.Errorf("no token: %v", err)
	}
	if _, err := exportSender(cfg, nil, "splunk", none, []string{"AMASS_SECRET_SPLUNK_APIKEY=t"}); err != nil {
		t.Errorf("a token in the environment: %v", err)
	}
	if _, err := exportSender(cfg, nil, "syslog", none, nil); err == nil {
		t.Error("a system amass does not send to was accepted")
	}
}

// amass export takes its own command and flags: jsonl unless a format is
// named, and none of a review's flags.
func TestExportCommand(t *testing.T) {
	var out, errout bytes.Buffer
	if err := RunExport(nil, &out, &errout, nil); err == nil || !strings.Contains(err.Error(), "findings") {
		t.Errorf("amass export with no kind: %v", err)
	}
	if err := RunExport(nil, &out, &errout, []string{"family"}); err == nil {
		t.Error("amass export ran a lens")
	}
	if err := RunExport(nil, &out, &errout, []string{"changes", "-with", "acme.example"}); err == nil ||
		!strings.Contains(err.Error(), "not defined") {
		t.Errorf("amass export took a lens's flag: %v", err)
	}
	if err := RunExport(nil, &out, &errout, []string{"findings", "-reviewer", "me"}); err == nil ||
		!strings.Contains(err.Error(), "not defined") {
		t.Errorf("amass export took a review flag: %v", err)
	}
	if err := RunLens(nil, &out, &errout, []string{"family", "-to", "splunk"}); err == nil ||
		!strings.Contains(err.Error(), "not defined") {
		t.Errorf("amass lens took an export flag: %v", err)
	}
	if err := RunLens(nil, &out, &errout, []string{"family", "-o", "x"}); err == nil ||
		!strings.Contains(err.Error(), "not defined") {
		t.Errorf("amass lens took an export flag: %v", err)
	}
}
