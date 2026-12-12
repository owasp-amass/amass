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
	if err := exportFindings(ctx, g, "acme.example", "", lens.LensLimits{}, export.FormatJSONL, "", nil, "",
		&out); err != nil {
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
	if err := exportFindings(ctx, g, "acme.example", "", lens.LensLimits{}, export.FormatCSV, path, nil, "",
		&out); err != nil {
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
		"no subject": exportFindings(ctx, g, "", "", lens.LensLimits{}, export.FormatJSONL, "", nil, "", &out),
		"not stored": exportFindings(ctx, g, "missing.example", "", lens.LensLimits{}, export.FormatJSONL, "", nil, "", &out),
		"text":       exportFindings(ctx, g, "acme.example", "", lens.LensLimits{}, "text", "", nil, "", &out),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
}

// fakeSender takes findings as a system would, or refuses them.
type fakeSender struct {
	got []export.Finding
	err error
}

func (f *fakeSender) Send(_ context.Context, findings []export.Finding) (int, error) {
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
	if err := exportFindings(ctx, g, "acme.example", "", lens.LensLimits{}, export.FormatJSONL, path, send, "splunk",
		&out); err != nil {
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
	if err := exportFindings(ctx, g, "acme.example", "", lens.LensLimits{}, export.FormatJSONL, "", send, "splunk",
		&out); err == nil || out.Len() != 0 {
		t.Errorf("a refusal: %v, printed %q", err, out.String())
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
