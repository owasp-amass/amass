// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// What a scan reached is compared with what Amass holds: a name it
// reached that Amass never stored is not seen, and one Amass holds that
// it never reached is unknown to it, a gap in what was scanned.
func TestReconcileScan(t *testing.T) {
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	path := filepath.Join(t.TempDir(), "results.jsonl")
	scan := `{"template-id":"tech-detect","host":"https://portal.owasp.org","ip":"203.0.113.11","port":"443"}
{"template-id":"tech-detect","host":"https://unseen.owasp.org","ip":"203.0.113.77","port":"443"}
`
	if err := os.WriteFile(path, []byte(scan), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errout bytes.Buffer
	d := delivery{format: export.FormatJSONL, out: &out, errout: &errout}
	req := exportRequest{operation: "export-reconcile", scan: path}
	if err := exportReconcile(context.Background(), g, catalog, g.Assets["owasp.org"], req, time.Time{}, d); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errout.String(), "Compared the Nuclei scan "+path+" with what Amass holds for owasp.org") {
		t.Errorf("summary:\n%s", errout.String())
	}
	records := out.String()
	for _, want := range []string{
		`"difference":"not_seen","reason":"never","kind":"name","asset":"unseen.owasp.org"`,
		`"difference":"unknown_to_inventory","kind":"name","asset":"www.owasp.org"`,
	} {
		if !strings.Contains(records, want) {
			t.Errorf("no %s in:\n%s", want, records)
		}
	}
	if strings.Contains(records, `"kind":"name","asset":"portal.owasp.org"`) {
		t.Errorf("a name both hold was reported:\n%s", records)
	}

	if _, _, err := readScanFile(filepath.Join(t.TempDir(), "none.jsonl")); err == nil {
		t.Error("a scan that is not there was read")
	}
}

// -scan is for reconcile alone, and one source is compared at a time.
func TestReconcileScanRequest(t *testing.T) {
	d := delivery{format: export.FormatJSONL}
	for name, req := range map[string]exportRequest{
		"a scan for findings":     {operation: "export-findings", scan: "r.jsonl"},
		"a scan and a file":       {operation: "export-reconcile", scan: "r.jsonl", inventory: "i.csv"},
		"a scan and a system":     {operation: "export-reconcile", scan: "r.jsonl", from: "netbox"},
		"nothing to compare with": {operation: "export-reconcile"},
	} {
		if err := req.check(d); err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
	if err := (exportRequest{operation: "export-reconcile", scan: "r.jsonl"}).check(d); err != nil {
		t.Errorf("a scan was refused: %v", err)
	}
}
