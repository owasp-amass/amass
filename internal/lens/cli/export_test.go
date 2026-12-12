// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	if err := exportFindings(ctx, g, "acme.example", "", lens.LensLimits{}, export.FormatJSONL, "", &out); err != nil {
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
	if err := exportFindings(ctx, g, "acme.example", "", lens.LensLimits{}, export.FormatCSV, path, &out); err != nil {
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
		"no subject": exportFindings(ctx, g, "", "", lens.LensLimits{}, export.FormatJSONL, "", &out),
		"not stored": exportFindings(ctx, g, "missing.example", "", lens.LensLimits{}, export.FormatJSONL, "", &out),
		"text":       exportFindings(ctx, g, "acme.example", "", lens.LensLimits{}, "text", "", &out),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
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
	if err := RunLens(nil, &out, &errout, []string{"family", "-o", "x"}); err == nil ||
		!strings.Contains(err.Error(), "not defined") {
		t.Errorf("amass lens took an export flag: %v", err)
	}
}
