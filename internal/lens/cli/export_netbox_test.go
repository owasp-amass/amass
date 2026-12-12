// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/inventory/netbox"
)

// netboxStub answers as a NetBox that holds the addresses given, takes
// what it is sent, and records the requests that change it.
type netboxStub struct {
	mu        sync.Mutex
	addresses []map[string]any
	changes   []string
}

func (s *netboxStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Method != http.MethodGet {
		s.changes = append(s.changes, r.Method+" "+r.URL.Path)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 9})
		return
	}
	results := []map[string]any{}
	if strings.HasSuffix(r.URL.Path, "/ipam/ip-addresses/") && r.URL.Query().Get("offset") == "0" {
		results = append(results, s.addresses...)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"count": len(results), "results": results})
}

func stubClient(t *testing.T, stub *netboxStub) *netbox.Client {
	t.Helper()
	srv := httptest.NewServer(stub)
	t.Cleanup(srv.Close)
	client, err := netbox.New(srv.URL, "nbt_key.token")
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// -format netbox writes the files NetBox imports: the subject's own
// addresses with their network's length and the name that points at each,
// and its networks; what NetBox has no place for is said, not written.
func TestExportNetBoxFiles(t *testing.T) {
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	dir := filepath.Join(t.TempDir(), "netbox")

	var out, errout bytes.Buffer
	d := delivery{format: netboxName, path: dir, out: &out, errout: &errout}
	req := exportRequest{operation: "export-inventory", netboxOptions: netbox.Options{
		Description: netbox.DefaultDescription}}
	if err := exportNetBoxFiles(context.Background(), g, catalog, g.Assets["owasp.org"], req, d); err != nil {
		t.Fatal(err)
	}
	addresses, err := os.ReadFile(filepath.Join(dir, netbox.FileAddresses))
	if err != nil || !strings.Contains(string(addresses), "203.0.113.11/24,active,portal.owasp.org,") ||
		strings.Contains(string(addresses), "151.101.1.1") {
		t.Errorf("addresses: %s, %v", addresses, err)
	}
	prefixes, err := os.ReadFile(filepath.Join(dir, netbox.FilePrefixes))
	if err != nil || !strings.Contains(string(prefixes), "203.0.113.0/24,active,") {
		t.Errorf("prefixes: %s, %v", prefixes, err)
	}
	if _, err := os.Stat(filepath.Join(dir, netbox.FileASNs)); err == nil {
		t.Error("autonomous systems were written with no registry to file them under")
	}
	if !strings.Contains(out.String(), "Wrote "+filepath.Join(dir, netbox.FileAddresses)) ||
		!strings.Contains(errout.String(), "names are left out") {
		t.Errorf("printed:\n%s\n%s", out.String(), errout.String())
	}
}

// -to netbox shows what NetBox lacks and changes nothing; with -apply it
// creates that and sets an empty DNS name, and never removes or replaces.
func TestExportToNetBox(t *testing.T) {
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	root := g.Assets["owasp.org"]
	ctx := context.Background()

	stub := &netboxStub{}
	var out, errout bytes.Buffer
	d := delivery{format: export.FormatJSONL, to: netboxName, out: &out, errout: &errout}
	req := exportRequest{operation: "export-inventory", netbox: stubClient(t, stub),
		netboxOptions: netbox.Options{Tag: netbox.DefaultTag, Description: netbox.DefaultDescription}}
	if err := exportToNetBox(ctx, g, catalog, root, req, d); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "create address 203.0.113.11/24 (portal.owasp.org)") ||
		!strings.Contains(out.String(), "create network 203.0.113.0/24") ||
		!strings.Contains(out.String(), "Nothing was changed in NetBox") || len(stub.changes) != 0 {
		t.Fatalf("a dry run printed:\n%s\nand changed %v", out.String(), stub.changes)
	}

	out.Reset()
	req.apply = true
	if err := exportToNetBox(ctx, g, catalog, root, req, d); err != nil {
		t.Fatal(err)
	}
	changed := strings.Join(stub.changes, "\n")
	if !strings.Contains(out.String(), "Created 1 addresses, 1 networks") ||
		!strings.Contains(changed, "POST /api/ipam/ip-addresses/") || !strings.Contains(changed, "POST /api/extras/tags/") ||
		strings.Contains(changed, "DELETE") || strings.Contains(changed, "PUT") {
		t.Errorf("applied:\n%s\nrequests:\n%s", out.String(), changed)
	}

	// an address NetBox holds with no DNS name is given its name, and one
	// it holds is not created again
	stub = &netboxStub{addresses: []map[string]any{{"id": 4, "address": "203.0.113.11/24", "dns_name": ""}}}
	req.netbox, req.apply = stubClient(t, stub), false
	out.Reset()
	if err := exportToNetBox(ctx, g, catalog, root, req, d); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "set DNS name portal.owasp.org on 203.0.113.11/24") ||
		strings.Contains(out.String(), "create address 203.0.113.11") {
		t.Errorf("an address NetBox holds:\n%s", out.String())
	}
}

// amass export reconcile -from netbox compares what NetBox holds with what
// Amass holds, as it does a file.
func TestReconcileFromNetBox(t *testing.T) {
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	stub := &netboxStub{addresses: []map[string]any{
		{"id": 4, "address": "203.0.113.11/24", "dns_name": "portal.owasp.org", "status": map[string]any{"value": "active"}},
		{"id": 5, "address": "203.0.113.77/24", "dns_name": "unseen.owasp.org", "status": map[string]any{"value": "active"}},
	}}

	var out, errout bytes.Buffer
	d := delivery{format: export.FormatJSONL, out: &out, errout: &errout}
	req := exportRequest{operation: "export-reconcile", from: netboxName, netbox: stubClient(t, stub)}
	if err := exportReconcile(context.Background(), g, catalog, g.Assets["owasp.org"], req, time.Time{}, d); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errout.String(), "Compared NetBox with what Amass holds for owasp.org") ||
		len(stub.changes) != 0 {
		t.Errorf("summary:\n%s\nchanges: %v", errout.String(), stub.changes)
	}
	records := out.String()
	if !strings.Contains(records, `"difference":"not_seen","reason":"never","kind":"name","asset":"unseen.owasp.org"`) ||
		!strings.Contains(records, `"difference":"unknown_to_inventory","kind":"name","asset":"www.owasp.org"`) ||
		strings.Contains(records, `"asset":"portal.owasp.org"`) {
		t.Errorf("records:\n%s", records)
	}
}

// A request that asks for what its export does not do is refused before
// anything is read, and NetBox's settings are checked.
func TestNetBoxRequests(t *testing.T) {
	file := delivery{format: export.FormatJSONL}
	for name, c := range map[string]struct {
		req exportRequest
		d   delivery
	}{
		"findings to NetBox":          {exportRequest{operation: "export-findings"}, delivery{format: export.FormatJSONL, to: netboxName}},
		"-apply without NetBox":       {exportRequest{operation: "export-inventory", apply: true}, file},
		"NetBox files with no folder": {exportRequest{operation: "export-inventory"}, delivery{format: netboxName}},
		"NetBox files of findings":    {exportRequest{operation: "export-findings"}, delivery{format: netboxName, path: "x"}},
		"-from on the inventory":      {exportRequest{operation: "export-inventory", from: netboxName}, file},
		"-from a system not read":     {exportRequest{operation: "export-reconcile", from: "sheet"}, file},
		"a file and NetBox":           {exportRequest{operation: "export-reconcile", from: netboxName, inventory: "a.csv"}, file},
		"reconcile with nothing":      {exportRequest{operation: "export-reconcile"}, file},
		"a format records are not in": {exportRequest{operation: "export-inventory"}, delivery{format: "xml"}},
	} {
		if err := c.req.check(c.d); err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
	for name, c := range map[string]struct {
		req exportRequest
		d   delivery
	}{
		"the inventory to NetBox": {exportRequest{operation: "export-inventory", apply: true}, delivery{format: export.FormatJSONL, to: netboxName}},
		"NetBox files":            {exportRequest{operation: "export-inventory"}, delivery{format: netboxName, path: "x"}},
		"reconcile from NetBox":   {exportRequest{operation: "export-reconcile", from: netboxName}, file},
	} {
		if err := c.req.check(c.d); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	cfg := config.NewConfig()
	none := func(string) (string, bool) { return "", false }
	if _, err := netboxClient(cfg, nil, none, nil); err == nil || !strings.Contains(err.Error(), "lacks url") {
		t.Errorf("no settings: %v", err)
	}
	cfg.Options[config.ExportOption] = map[string]interface{}{
		netboxName: map[string]interface{}{"url": "https://netbox.example", "rir": "ARIN", "tag": "found"}}
	if _, err := netboxClient(cfg, nil, none, nil); err == nil ||
		!strings.Contains(err.Error(), "amass secrets set -set export NetBox apikey") {
		t.Errorf("no token: %v", err)
	}
	if _, err := netboxClient(cfg, nil, none, []string{"AMASS_SECRET_NETBOX_APIKEY=t"}); err != nil {
		t.Errorf("a token in the environment: %v", err)
	}
	if opt := netboxOptions(cfg); opt.RIR != "ARIN" || opt.Tag != "found" || !opt.TagInFiles {
		t.Errorf("options: %+v", opt)
	}
	cfg.Options[config.ExportOption] = map[string]interface{}{
		netboxName: map[string]interface{}{"url": "https://netbox.example", "site": "x"}}
	if _, err := netboxClient(cfg, nil, none, nil); err == nil || !strings.Contains(err.Error(), "not site") {
		t.Errorf("a setting it does not have: %v", err)
	}
}
