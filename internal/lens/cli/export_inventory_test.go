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
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// amass export inventory writes a domain's assets as records, and what it
// writes as CSV is an inventory amass export reconcile reads back with
// nothing to report but the kinds a file cannot say more of.
func TestExportInventoryAndBack(t *testing.T) {
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	root := g.Assets["owasp.org"]
	ctx := context.Background()

	var out, errout bytes.Buffer
	d := delivery{format: export.FormatJSONL, out: &out, errout: &errout}
	if err := exportInventory(ctx, g, catalog, root, lens.LensLimits{}, d); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var rec export.Asset
		if err := json.Unmarshal([]byte(line), &rec); err != nil || rec.Schema != export.AssetSchema ||
			rec.Subject != "owasp.org" || rec.Asset == "" {
			t.Fatalf("record %s: %v", line, err)
		}
		kinds[rec.Kind]++
	}
	if kinds["name"] < 3 || kinds["service"] == 0 || kinds["network"] == 0 || kinds["domain"] == 0 {
		t.Errorf("kinds exported: %v", kinds)
	}

	path := filepath.Join(t.TempDir(), "inventory.csv")
	d = delivery{format: export.FormatCSV, path: path, out: &out, errout: &errout}
	if err := exportInventory(ctx, g, catalog, root, lens.LensLimits{}, d); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errout.Reset()
	d = delivery{format: export.FormatJSONL, out: &out, errout: &errout}
	if err := exportReconcile(ctx, g, catalog, root, exportRequest{inventory: path}, time.Time{}, d); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out.String()) != "" {
		t.Errorf("an inventory Amass wrote differs from what Amass holds:\n%s", out.String())
	}
	if !strings.Contains(errout.String(), "Disagree: 0") || !strings.Contains(errout.String(), "Kinds compared: name") {
		t.Errorf("summary:\n%s", errout.String())
	}
}

// amass export reconcile reports what the file does not list, what Amass
// does not hold and where the two disagree, counts what is outside the
// subject, and prints what it counted apart from the records.
func TestExportReconcile(t *testing.T) {
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	root := g.Assets["owasp.org"]
	ctx := context.Background()

	path := filepath.Join(t.TempDir(), "cmdb.csv")
	sheet := "Host,IP,State,Dept\n" +
		"owasp.org,,in use,OWASP Foundation\n" +
		"www.owasp.org,203.0.113.99,in use,OWASP Foundation\n" +
		"portal.owasp.org,203.0.113.11,scrapped,Some Other Company\n" +
		"missing.owasp.org,,in use,\n" +
		"www.utica.edu,,in use,\n"
	if err := os.WriteFile(path, []byte(sheet), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errout bytes.Buffer
	d := delivery{format: export.FormatJSONL, out: &out, errout: &errout}
	req := exportRequest{inventory: path, columns: "name=Host,address=IP,status=State,owner=Dept", retired: "Scrapped"}
	if err := exportReconcile(ctx, g, catalog, root, req, time.Time{}, d); err != nil {
		t.Fatal(err)
	}
	got := map[string]export.Difference{}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var rec export.Difference
		if err := json.Unmarshal([]byte(line), &rec); err != nil || rec.Schema != export.DifferenceSchema ||
			rec.Subject != "owasp.org" || rec.Time == "" {
			t.Fatalf("record %s: %v", line, err)
		}
		got[rec.Difference+" "+rec.Reason+" "+rec.Kind+" "+rec.Asset] = rec
	}
	for _, want := range []string{
		"disagreement addresses_differ name www.owasp.org",
		"disagreement retired_but_seen name portal.owasp.org",
		"disagreement owner_differs name portal.owasp.org",
		"not_seen never name missing.owasp.org",
	} {
		if _, ok := got[want]; !ok {
			t.Errorf("no difference %q in\n%s", want, out.String())
		}
	}
	for key := range got {
		if strings.Contains(key, "utica") || strings.Contains(key, "name owasp.org") {
			t.Errorf("a difference that is none: %s", key)
		}
	}
	if d := got["disagreement addresses_differ name www.owasp.org"]; d.Inventory != "203.0.113.99" ||
		d.Amass != "151.101.1.1" || d.Row != 3 {
		t.Errorf("addresses differ: %+v", d)
	}
	summary := errout.String()
	if !strings.Contains(summary, "1 assets are outside the subject") || !strings.Contains(summary, "5 rows") ||
		!strings.Contains(summary, "everything stored") || !strings.Contains(summary, "name=Host") {
		t.Errorf("summary:\n%s", summary)
	}

	for name, req := range map[string]exportRequest{
		"no file":           {inventory: filepath.Join(t.TempDir(), "none.csv")},
		"an unknown column": {inventory: path, columns: "name=Nope"},
		"a bad column":      {inventory: path, columns: "colour=Host"},
	} {
		if err := exportReconcile(ctx, g, catalog, root, req, time.Time{}, d); err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
}

// amass export reconcile needs its file, and takes its flags.
func TestExportReconcileCommand(t *testing.T) {
	var out, errout bytes.Buffer
	if err := RunLens(nil, &out, &errout, []string{"family", "-inventory", "x.csv"}); err == nil ||
		!strings.Contains(err.Error(), "not defined") {
		t.Errorf("amass lens took an export flag: %v", err)
	}
	g := graphtest.PlannedGraph{}
	err := runExport(context.Background(), g, exportRequest{operation: "export-reconcile", domain: "acme.example"},
		delivery{format: export.FormatJSONL, out: &out, errout: &errout})
	if err == nil || !strings.Contains(err.Error(), "-inventory") {
		t.Errorf("no inventory file: %v", err)
	}
}
