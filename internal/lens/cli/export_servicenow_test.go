// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/inventory/servicenow"
)

// servicenowStub answers as a ServiceNow instance whose CMDB holds the
// records given, and whose engine creates what it is given.
type servicenowStub struct {
	mu      sync.Mutex
	records []map[string]any
	given   []string
}

func (s *servicenowStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Method == http.MethodGet {
		results := []map[string]any{}
		if r.URL.Query().Get("sysparm_offset") == "0" {
			results = append(results, s.records...)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": results})
		return
	}
	body, _ := io.ReadAll(r.Body)
	var in struct {
		Items []struct {
			ClassName string         `json:"className"`
			Values    map[string]any `json:"values"`
		} `json:"items"`
	}
	_ = json.Unmarshal(body, &in)
	done := []map[string]any{}
	for _, it := range in.Items {
		s.given = append(s.given, it.ClassName+" "+it.Values["name"].(string))
		done = append(done, map[string]any{"operation": "INSERT"})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"items": done}})
}

func servicenowClient(t *testing.T, stub *servicenowStub) *servicenow.Client {
	t.Helper()
	srv := httptest.NewServer(stub)
	t.Cleanup(srv.Close)
	client, err := servicenow.New(srv.URL, servicenow.Auth{Username: "amass", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// -to servicenow shows what the CMDB holds no record of and sends nothing;
// with -apply only that goes to the engine, never what the CMDB holds.
func TestExportToServiceNow(t *testing.T) {
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	root := g.Assets["owasp.org"]
	ctx := context.Background()

	stub := &servicenowStub{records: []map[string]any{
		{"sys_id": "1", "name": "web-01", "fqdn": "www.owasp.org", "ip_address": "151.101.1.1", "install_status": "Installed"},
	}}
	var out, errout bytes.Buffer
	d := delivery{format: export.FormatJSONL, to: servicenowName, out: &out, errout: &errout}
	req := exportRequest{operation: "export-inventory", system: servicenowSystem{api: servicenowClient(t, stub)}}
	if err := exportToSystem(ctx, g, catalog, root, req, d); err != nil {
		t.Fatal(err)
	}
	printed := out.String()
	if !strings.Contains(printed, "create name portal.owasp.org") || !strings.Contains(printed, "create address 203.0.113.11") ||
		!strings.Contains(printed, "create network 203.0.113.0/24") || strings.Contains(printed, "create name www.owasp.org") ||
		strings.Contains(printed, "151.101.1.1") || !strings.Contains(printed, "Nothing was sent to ServiceNow") ||
		len(stub.given) != 0 {
		t.Fatalf("a dry run printed:\n%s\nand gave %v", printed, stub.given)
	}

	out.Reset()
	req.apply = true
	if err := exportToSystem(ctx, g, catalog, root, req, d); err != nil {
		t.Fatal(err)
	}
	given := strings.Join(stub.given, "\n")
	if !strings.Contains(out.String(), "ServiceNow created") ||
		!strings.Contains(given, servicenow.DefaultNameClass+" portal.owasp.org") ||
		!strings.Contains(given, servicenow.DefaultAddressClass+" 203.0.113.11") ||
		strings.Contains(given, "www.owasp.org") {
		t.Errorf("applied:\n%s\ngiven:\n%s", out.String(), given)
	}

	// a kind whose class is none is neither shown nor sent
	stub.given = nil
	out.Reset()
	req.system = servicenowSystem{api: servicenowClient(t, stub), opt: servicenow.Options{NameClass: servicenow.NoClass}}
	if err := exportToSystem(ctx, g, catalog, root, req, d); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "create name") || strings.Contains(strings.Join(stub.given, " "), "owasp.org") {
		t.Errorf("names with no class for them:\n%s\n%v", out.String(), stub.given)
	}
}

// -format servicenow writes a file for each class, and -from servicenow
// compares what the CMDB holds with what Amass holds, as it does a file.
func TestServiceNowFilesAndReconcile(t *testing.T) {
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	root := g.Assets["owasp.org"]
	ctx := context.Background()

	var out, errout bytes.Buffer
	dir := filepath.Join(t.TempDir(), "sn")
	d := delivery{format: servicenowName, path: dir, out: &out, errout: &errout}
	req := exportRequest{operation: "export-inventory", system: servicenowSystem{
		opt: servicenow.Options{Description: servicenow.DefaultDescription}}}
	if err := exportSystemFiles(ctx, g, catalog, root, req, d); err != nil {
		t.Fatal(err)
	}
	names, err := os.ReadFile(filepath.Join(dir, "servicenow-"+servicenow.DefaultNameClass+".csv"))
	if err != nil || !strings.Contains(string(names), "portal.owasp.org,,"+servicenow.DefaultDescription) {
		t.Errorf("names: %s, %v", names, err)
	}
	if !strings.Contains(out.String(), "Wrote ") || !strings.Contains(errout.String(), "one file for each class") {
		t.Errorf("printed:\n%s\n%s", out.String(), errout.String())
	}

	stub := &servicenowStub{records: []map[string]any{
		{"sys_id": "1", "name": "portal", "fqdn": "portal.owasp.org", "ip_address": "203.0.113.11",
			"install_status": "Retired", "company": "OWASP Foundation"},
		{"sys_id": "2", "name": "unseen.owasp.org", "install_status": "Installed"},
	}}
	out.Reset()
	errout.Reset()
	d = delivery{format: export.FormatJSONL, out: &out, errout: &errout}
	req = exportRequest{operation: "export-reconcile", from: servicenowName,
		system: servicenowSystem{api: servicenowClient(t, stub)}}
	if err := exportReconcile(ctx, g, catalog, root, req, time.Time{}, d); err != nil {
		t.Fatal(err)
	}
	records := out.String()
	if !strings.Contains(errout.String(), "Compared ServiceNow with what Amass holds for owasp.org") ||
		!strings.Contains(records, `"difference":"disagreement","reason":"retired_but_seen","kind":"name","asset":"portal.owasp.org"`) ||
		!strings.Contains(records, `"difference":"not_seen","reason":"never","kind":"name","asset":"unseen.owasp.org"`) ||
		len(stub.given) != 0 {
		t.Errorf("summary:\n%s\nrecords:\n%s", errout.String(), records)
	}
}

// ServiceNow is made from its settings and its stored credentials: a
// user's name and password, or a token; files need neither.
func TestNewServiceNowSystem(t *testing.T) {
	settings := map[string]string{"url": "https://acme.service.example", "tables": "cmdb_ci_server, cmdb_ci_netgear",
		"source": "Other Automated", "name_class": "none"}
	stored := map[string]string{"username": "amass", "password": "pw"}
	secret := func(source, field string) (string, error) {
		if source != servicenowSource {
			return "", nil
		}
		return stored[field], nil
	}
	made, err := newServiceNowSystem(settings, secret, true)
	if err != nil {
		t.Fatal(err)
	}
	sn := made.(servicenowSystem)
	if strings.Join(sn.tables, " ") != "cmdb_ci_server cmdb_ci_netgear" || sn.opt.Source != "Other Automated" ||
		sn.opt.NameClass != servicenow.NoClass || sn.api == nil || made.label() != "ServiceNow" {
		t.Errorf("made: %+v", sn)
	}
	delete(stored, "password")
	if _, err := newServiceNowSystem(settings, secret, true); err == nil ||
		!strings.Contains(err.Error(), "amass secrets set -set export ServiceNow username") {
		t.Errorf("a name with no password: %v", err)
	}
	if made, err := newServiceNowSystem(settings, secret, false); err != nil || made.(servicenowSystem).api != nil {
		t.Errorf("for files: %+v, %v", made, err)
	}
	stored["apikey"] = "token"
	if _, err := newServiceNowSystem(settings, secret, true); err != nil {
		t.Errorf("a token: %v", err)
	}
	settings["class"] = "x"
	if _, err := newServiceNowSystem(settings, secret, true); err == nil || !strings.Contains(err.Error(), "not class") {
		t.Errorf("a setting it does not have: %v", err)
	}
}
