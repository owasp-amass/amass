// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package servicenow

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/inventory"
)

// fake is a ServiceNow instance: tables of records it gives a page at a
// time, and an engine that creates what it has no record of and matches
// what it has.
type fake struct {
	mu       sync.Mutex
	tables   map[string][]map[string]any
	requests []string
	queries  []string
	auth     []string
	posted   []map[string]any
	refuse   bool
	known    map[string]bool
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/api/now/")
	f.requests = append(f.requests, r.Method+" "+path)
	f.queries = append(f.queries, r.URL.RawQuery)
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	switch {
	case r.Method == http.MethodGet && strings.HasPrefix(path, "table/"):
		all := f.tables[strings.TrimPrefix(path, "table/")]
		limit, _ := strconv.Atoi(r.URL.Query().Get("sysparm_limit"))
		offset, _ := strconv.Atoi(r.URL.Query().Get("sysparm_offset"))
		// this instance gives two records a page, whatever is asked for
		limit = min(limit, 2)
		page := []map[string]any{}
		if offset < len(all) {
			page = all[offset:min(offset+limit, len(all))]
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": page})
	case r.Method == http.MethodPost && path == "identifyreconcile":
		if f.refuse {
			http.Error(w, `{"error":{"message":"User Not Authorized"}}`, http.StatusForbidden)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var in struct {
			Items []map[string]any `json:"items"`
		}
		_ = json.Unmarshal(body, &in)
		var done []map[string]any
		for _, it := range in.Items {
			f.posted = append(f.posted, it)
			name := it["values"].(map[string]any)["name"].(string)
			switch {
			case strings.HasPrefix(name, "bad."):
				done = append(done, map[string]any{"errors": []map[string]any{{"error": "ABANDONED",
					"message": "no identification rule"}}})
			case f.known[name]:
				done = append(done, map[string]any{"operation": "UPDATE"})
			default:
				done = append(done, map[string]any{"operation": "INSERT", "sysId": "new"})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"items": done}})
	default:
		http.NotFound(w, r)
	}
}

func newFake() *fake {
	return &fake{known: map[string]bool{}, tables: map[string][]map[string]any{
		DefaultTable: {
			{"sys_id": "a1", "name": "web-01", "fqdn": "www.acme.example", "ip_address": "198.51.100.7",
				"install_status": "Installed", "company": "Acme Example", "sys_class_name": "Linux Server"},
			{"sys_id": "a2", "name": "old.acme.example", "fqdn": "", "ip_address": "198.51.100.8",
				"install_status": "Retired", "company": map[string]any{"display_value": "Acme Example", "link": "x"}},
			{"sys_id": "a3", "name": "198.51.100.0/24", "install_status": "Installed"},
			{"sys_id": "a4", "name": "Payroll application", "install_status": "Installed"},
		},
		"cmdb_ci_server": {
			{"sys_id": "a1", "name": "web-01", "fqdn": "www.acme.example", "ip_address": "198.51.100.7"},
			{"sys_id": "b1", "name": "db.acme.example", "ip_address": "198.51.100.9", "install_status": "Installed"},
		},
	}}
}

func held() inventory.Held {
	return inventory.Held{Items: []inventory.Item{
		{Kind: inventory.Name, Key: "www.acme.example"},
		{Kind: inventory.Name, Key: "new.acme.example"},
		{Kind: inventory.Name, Key: "old.acme.example"},
		{Kind: inventory.Address, Key: "198.51.100.7"},
		{Kind: inventory.Address, Key: "203.0.113.5"},
		{Kind: inventory.Address, Key: "192.0.2.50", Derived: true},
		{Kind: inventory.Network, Key: "198.51.100.0/24"},
		{Kind: inventory.Network, Key: "203.0.113.0/28"},
		{Kind: inventory.ASN, Key: "64496"},
	}}
}

// The CMDB is read a table at a time, each record once, with each
// reference as what it displays; what it holds reads as an inventory; and
// the credentials are sent as their kind is sent.
func TestReadAndInventory(t *testing.T) {
	f := newFake()
	srv := httptest.NewServer(f)
	defer srv.Close()

	c, err := New(srv.URL+"/", Auth{Username: "amass", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := c.Read(context.Background(), []string{DefaultTable, "cmdb_ci_server"})
	if err != nil {
		t.Fatal(err)
	}
	if !snap.names["www.acme.example"] || !snap.names["old.acme.example"] || !snap.names["db.acme.example"] ||
		!snap.addresses["198.51.100.7"] || !snap.networks["198.51.100.0/24"] || snap.addresses["198.51.100.0"] ||
		len(snap.rows) != 5 {
		t.Errorf("snapshot: %+v", snap)
	}
	if f.auth[0] != "Basic YW1hc3M6cHc=" || !strings.Contains(f.queries[0], "sysparm_display_value=true") ||
		!strings.Contains(f.queries[0], "sysparm_query=ORDERBYsys_id") || !strings.Contains(f.queries[0], "sysparm_fields=") {
		t.Errorf("request: %q %q", f.auth[0], f.queries[0])
	}

	inv, err := snap.Inventory()
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]inventory.Item{}
	for _, it := range inv.Items {
		by[string(it.Kind)+" "+it.Key] = it
	}
	if n := by["name www.acme.example"]; n.Owner != "Acme Example" || n.Statuses[0] != "installed" ||
		n.Addresses[0] != "198.51.100.7" {
		t.Errorf("a name: %+v", n)
	}
	if n := by["name old.acme.example"]; n.Statuses[0] != "retired" || n.Owner != "Acme Example" {
		t.Errorf("a retired name: %+v", n)
	}
	if _, ok := by["network 198.51.100.0/24"]; !ok || inv.Unread != 1 {
		t.Errorf("inventory: %d unread, %v", inv.Unread, by)
	}

	token, err := New(srv.URL, Auth{Token: "tok"})
	if err != nil || token.auth != "Bearer tok" {
		t.Errorf("a token: %+v, %v", token, err)
	}
	if empty, err := c.Read(context.Background(), []string{"cmdb_ci_none"}); err != nil || len(empty.rows) != 0 {
		t.Errorf("an empty table: %+v, %v", empty, err)
	} else if inv, err := empty.Inventory(); err != nil || len(inv.Items) != 0 {
		t.Errorf("an empty inventory: %+v, %v", inv, err)
	}
}

// Only what the CMDB was read to lack is given the engine, each item with
// its class, its source and a key of its own; what the engine did is
// counted, and what it would not take is said.
func TestMissingAndApply(t *testing.T) {
	f := newFake()
	srv := httptest.NewServer(f)
	defer srv.Close()
	ctx := context.Background()
	c, _ := New(srv.URL, Auth{Token: "tok"})

	snap, err := c.Read(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := Wanted(held())
	if strings.Join(p.Names, " ") != "new.acme.example old.acme.example www.acme.example" ||
		strings.Join(p.Addresses, " ") != "198.51.100.7 203.0.113.5" || len(p.Networks) != 2 {
		t.Fatalf("wanted: %+v", p)
	}
	p = p.Missing(snap)
	if strings.Join(p.Names, " ") != "new.acme.example" || strings.Join(p.Addresses, " ") != "203.0.113.5" ||
		strings.Join(p.Networks, " ") != "203.0.113.0/28" || p.Count() != 3 {
		t.Fatalf("missing: %+v", p)
	}

	p.Names = append(p.Names, "bad.acme.example", "known.acme.example")
	f.known["known.acme.example"] = true
	res, err := c.Apply(ctx, p, Options{Description: DefaultDescription})
	if err != nil {
		t.Fatal(err)
	}
	if res.Created != 3 || res.Matched != 1 || len(res.Errors) != 1 ||
		!strings.Contains(res.Errors[0], "name bad.acme.example: ABANDONED no identification rule") {
		t.Errorf("result: %+v", res)
	}
	first := f.posted[0]
	source := first["sys_object_source_info"].(map[string]any)
	values := first["values"].(map[string]any)
	if first["className"] != DefaultNameClass || source["source_name"] != DefaultSource ||
		source["source_native_key"] != "name:new.acme.example" || values["name"] != "new.acme.example" ||
		values["short_description"] != DefaultDescription || values["ip_address"] != nil {
		t.Errorf("the first item: %v", first)
	}
	address := f.posted[3]
	if address["className"] != DefaultAddressClass || address["values"].(map[string]any)["ip_address"] != "203.0.113.5" {
		t.Errorf("an address: %v", address)
	}
	if last := len(f.queries) - 1; !strings.Contains(f.queries[last], "sysparm_data_source=Amass") {
		t.Errorf("the data source: %q", f.queries[last])
	}
	for _, r := range f.requests {
		if !strings.HasPrefix(r, "GET table/") && r != "POST identifyreconcile" {
			t.Errorf("a request of another kind: %s", r)
		}
	}

	// a class of none leaves its kind out, here and in what is shown
	n := len(f.posted)
	opt := Options{NameClass: NoClass, NetworkClass: "u_networks", Source: "Other Automated"}
	if _, err := c.Apply(ctx, p, opt); err != nil {
		t.Fatal(err)
	}
	if len(f.posted)-n != 2 || f.posted[n+1]["className"] != "u_networks" ||
		len(p.Without(opt).Names) != 0 || len(p.Without(opt).Addresses) != 1 {
		t.Errorf("with a class of none: %v", f.posted[n:])
	}
}

// A refusal stops the work and says what the instance said, never the
// credentials.
func TestApplyRefused(t *testing.T) {
	f := newFake()
	f.refuse = true
	srv := httptest.NewServer(f)
	defer srv.Close()
	c, _ := New(srv.URL, Auth{Username: "amass", Password: "hunter2"})
	res, err := c.Apply(context.Background(), Plan{Names: []string{"new.acme.example"}}, Options{})
	if err == nil || res.Created != 0 || !strings.Contains(err.Error(), "403") ||
		!strings.Contains(err.Error(), "Not Authorized") || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("refused: %+v, %v", res, err)
	}
}

// The import files are one for each class, in columns named as the
// class's fields.
func TestWriteFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "servicenow")
	files, err := WriteFiles(dir, Wanted(held()), Options{Description: DefaultDescription})
	if err != nil || len(files) != 3 {
		t.Fatalf("files %v, %v", files, err)
	}
	file, err := os.Open(filepath.Join(dir, "servicenow-"+DefaultAddressClass+".csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	rows, err := csv.NewReader(file).ReadAll()
	if err != nil || strings.Join(rows[0], ",") != "name,ip_address,short_description,discovery_source" ||
		strings.Join(rows[1], ",") != "198.51.100.7,198.51.100.7,"+DefaultDescription+","+DefaultSource || len(rows) != 3 {
		t.Errorf("addresses: %v, %v", rows, err)
	}
	if files, err := WriteFiles(dir, Plan{}, Options{}); err != nil || len(files) != 0 {
		t.Errorf("nothing to write: %v, %v", files, err)
	}
}

// A client needs an address credentials are safe on, and credentials.
func TestNew(t *testing.T) {
	for name, err := range map[string]error{
		"no address":     second(New("", Auth{Token: "t"})),
		"plain http":     second(New("http://acme.service.example", Auth{Token: "t"})),
		"no credentials": second(New("https://acme.service.example", Auth{})),
		"a name alone":   second(New("https://acme.service.example", Auth{Username: "amass"})),
	} {
		if err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func second[T any](_ T, err error) error { return err }

// The tables of software and of certificates are read with the fields
// only they have, each as stored as well as shown, so that a date is
// read whatever the user's format; a record read before from a parent
// table is replaced by what its own table says.
func TestReadSoftwareAndCertificates(t *testing.T) {
	f := newFake()
	both := func(shown, stored string) map[string]any {
		return map[string]any{"display_value": shown, "value": stored}
	}
	f.tables[SoftwareTable] = []map[string]any{
		{"sys_id": both("s1", "s1"), "name": both("nginx", "nginx"), "version": both("1.18.0", "1.18.0"),
			"install_status": both("Installed", "1"), "company": both("Acme Example", "c1")},
	}
	f.tables[CertificateTable] = []map[string]any{
		{"sys_id": both("c1", "c1"), "name": both("www.acme.example", "www.acme.example"),
			"serial_number": both("0A:1B", "0A:1B"), "valid_to": both("03/01/2027 07:00:00", "2027-03-01 12:00:00"),
			"install_status": both("Installed", "1")},
	}
	// the certificate is in the base table too, without its own fields
	f.tables[DefaultTable] = append(f.tables[DefaultTable], map[string]any{"sys_id": "c1",
		"name": "www.acme.example", "install_status": "Installed"})
	srv := httptest.NewServer(f)
	defer srv.Close()
	c, err := New(srv.URL, Auth{Token: "t"})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := c.Read(context.Background(), []string{DefaultTable, SoftwareTable, CertificateTable})
	if err != nil {
		t.Fatal(err)
	}
	inv, err := snap.Inventory()
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]inventory.Item{}
	for _, it := range inv.Items {
		by[string(it.Kind)+" "+it.Key] = it
	}
	if sw := by["software nginx"]; sw.Version != "1.18.0" || sw.Owner != "Acme Example" {
		t.Errorf("the software: %+v", sw)
	}
	if cert := by["certificate a1b"]; cert.Expires.Format(time.RFC3339) != "2027-03-01T12:00:00Z" {
		t.Errorf("the certificate: %+v", cert)
	}
	if len(snap.rows) != 6 {
		t.Errorf("%d rows: %v", len(snap.rows), snap.rows)
	}
	var asked []string
	for i, req := range f.requests {
		if strings.Contains(req, SoftwareTable) || strings.Contains(req, CertificateTable) {
			asked = append(asked, f.queries[i])
		}
	}
	// each table is read until a page has none
	if len(asked) != 4 || !strings.Contains(asked[0], "version") || !strings.Contains(asked[2], "valid_to") ||
		!strings.Contains(asked[2], "sysparm_display_value=all") {
		t.Errorf("what was asked: %v", asked)
	}
}
