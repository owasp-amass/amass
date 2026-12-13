// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package jiraassets

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/inventory"
)

// fake is an Assets workspace: object types with their attributes and
// objects, which it gives a page at a time and adds to when asked.
type fake struct {
	mu       sync.Mutex
	attrs    map[string][]map[string]any
	objects  map[string][]map[string]any
	requests []string
	auth     string
	created  []map[string]any
	refuse   bool
	pageMax  int
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/jsm/assets/workspace/w1/v1/")
	f.requests = append(f.requests, r.Method+" "+path)
	f.auth = r.Header.Get("Authorization")
	body, _ := io.ReadAll(r.Body)
	switch {
	case r.Method == http.MethodGet && strings.HasSuffix(path, "/attributes"):
		typeID := strings.TrimSuffix(strings.TrimPrefix(path, "objecttype/"), "/attributes")
		_ = json.NewEncoder(w).Encode(f.attrs[typeID])
	case r.Method == http.MethodPost && path == "object/aql":
		var q struct {
			Query string `json:"qlQuery"`
		}
		_ = json.Unmarshal(body, &q)
		all := f.objects[strings.TrimPrefix(q.Query, "objectTypeId = ")]
		start, _ := strconv.Atoi(r.URL.Query().Get("startAt"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("maxResults"))
		if f.pageMax > 0 {
			limit = f.pageMax
		}
		page := []map[string]any{}
		if start < len(all) {
			page = all[start:min(start+limit, len(all))]
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"values": page, "total": len(all),
			"isLast": start+len(page) >= len(all)})
	case r.Method == http.MethodPost && path == "object/create":
		if f.refuse {
			http.Error(w, `{"errorMessages":["You do not have permission to create objects"]}`, http.StatusForbidden)
			return
		}
		var o map[string]any
		_ = json.Unmarshal(body, &o)
		f.created = append(f.created, o)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "900"})
	default:
		http.NotFound(w, r)
	}
}

// value is an object's attribute as Assets gives it.
func value(attributeID any, v string) map[string]any {
	return map[string]any{"objectTypeAttributeId": attributeID,
		"objectAttributeValues": []map[string]any{{"value": v, "displayValue": v}}}
}

func newFake() *fake {
	return &fake{
		attrs: map[string][]map[string]any{
			"11": {{"id": "101", "name": "Name"}, {"id": "102", "name": "Lifecycle"}, {"id": "103", "name": "Company"},
				{"id": 104, "name": "Found by"}},
			"12": {{"id": "201", "name": "Key"}, {"id": "202", "name": "IP Address"}},
		},
		objects: map[string][]map[string]any{
			"11": {
				{"id": "1", "label": "www.acme.example", "attributes": []map[string]any{
					value("101", "WWW.Acme.Example"), value("102", "Active"), value("103", "Acme Example")}},
				{"id": 2, "label": "old.acme.example", "attributes": []map[string]any{
					value(101, "old.acme.example"), value("102", "Retired")}},
				{"id": "3", "label": "label-only.acme.example", "attributes": []map[string]any{}},
			},
			"12": {{"id": "4", "label": "ADDR-1", "attributes": []map[string]any{
				value("201", "ADDR-1"), value("202", "198.51.100.7")}}},
		},
	}
}

func options() Options {
	return Options{Mappings: []Mapping{{Kind: inventory.Name, TypeID: "11"},
		{Kind: inventory.Address, TypeID: "12", Attribute: "ip address"}},
		StatusAttribute: "Lifecycle", OwnerAttribute: "Company", SourceAttribute: "Found by"}
}

func client(t *testing.T, f *fake) *Client {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c, err := New(srv.URL+"/jsm/assets/workspace/w1/v1/", Auth{Email: "amass@acme.example", Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The objects of each mapped object type are read a page at a time, each
// named by its mapped attribute or else its label, and read as an
// inventory with the status and owner the options name.
func TestReadAndInventory(t *testing.T) {
	f := newFake()
	f.pageMax = 2
	c := client(t, f)
	snap, err := c.Read(context.Background(), options())
	if err != nil {
		t.Fatal(err)
	}
	if !snap.held[inventory.Name]["www.acme.example"] || !snap.held[inventory.Name]["label-only.acme.example"] ||
		!snap.held[inventory.Address]["198.51.100.7"] || len(snap.rows) != 4 {
		t.Errorf("snapshot: %+v", snap)
	}
	if kt := snap.types[inventory.Address]; kt.name != "202" || kt.typeID != "12" || kt.mark != "" {
		t.Errorf("the address type: %+v", kt)
	}
	if kt := snap.types[inventory.Name]; kt.name != "101" || kt.status != "102" || kt.owner != "103" || kt.mark != "104" {
		t.Errorf("the name type: %+v", kt)
	}
	if f.auth != "Basic YW1hc3NAYWNtZS5leGFtcGxlOnRvaw==" {
		t.Errorf("authorization %q", f.auth)
	}
	aql := 0
	for _, r := range f.requests {
		if r == "POST object/aql" {
			aql++
		}
	}
	if aql != 3 {
		t.Errorf("%d reads for three names two a page and one address: %v", aql, f.requests)
	}

	inv, err := snap.Inventory()
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]inventory.Item{}
	for _, it := range inv.Items {
		by[string(it.Kind)+" "+it.Key] = it
	}
	if n := by["name www.acme.example"]; n.Owner != "Acme Example" || n.Statuses[0] != "active" {
		t.Errorf("a name: %+v", n)
	}
	if n := by["name old.acme.example"]; n.Statuses[0] != "retired" {
		t.Errorf("a retired name: %+v", n)
	}
	if _, ok := by["address 198.51.100.7"]; !ok || len(inv.Items) != 4 {
		t.Errorf("inventory: %v", by)
	}
}

// Only what the workspace holds no object for is created, each in its
// kind's object type, named by the mapped attribute and marked where the
// type has the mark's attribute; kinds with no mapping are left alone.
func TestMissingAndApply(t *testing.T) {
	f := newFake()
	c := client(t, f)
	ctx := context.Background()
	opt := options()
	snap, err := c.Read(ctx, opt)
	if err != nil {
		t.Fatal(err)
	}
	held := inventory.Held{Items: []inventory.Item{
		{Kind: inventory.Name, Key: "www.acme.example", Label: "www.acme.example"},
		{Kind: inventory.Name, Key: "new.acme.example", Label: "new.acme.example"},
		{Kind: inventory.Address, Key: "198.51.100.7", Label: "198.51.100.7"},
		{Kind: inventory.Address, Key: "203.0.113.5", Label: "203.0.113.5"},
		{Kind: inventory.Address, Key: "192.0.2.50", Label: "192.0.2.50", Derived: true},
		{Kind: inventory.Network, Key: "203.0.113.0/28", Label: "203.0.113.0/28"},
	}}
	wanted := Wanted(held, opt)
	if len(wanted) != 4 || wanted[0].Value != "new.acme.example" || wanted[3].Value != "203.0.113.5" {
		t.Fatalf("wanted: %+v", wanted)
	}
	missing := snap.Missing(wanted)
	if len(missing) != 2 || missing[0].Value != "new.acme.example" || missing[1].Value != "203.0.113.5" {
		t.Fatalf("missing: %+v", missing)
	}

	n, err := c.Apply(ctx, missing, snap, opt)
	if err != nil || n != 2 || len(f.created) != 2 {
		t.Fatalf("created %d: %v", n, err)
	}
	name, _ := json.Marshal(f.created[0])
	if string(name) != `{"attributes":[{"objectAttributeValues":[{"value":"new.acme.example"}],"objectTypeAttributeId":"101"},`+
		`{"objectAttributeValues":[{"value":"OWASP Amass"}],"objectTypeAttributeId":"104"}],"objectTypeId":"11"}` {
		t.Errorf("a name was created as %s", name)
	}
	address, _ := json.Marshal(f.created[1])
	if string(address) != `{"attributes":[{"objectAttributeValues":[{"value":"203.0.113.5"}],"objectTypeAttributeId":"202"}],`+
		`"objectTypeId":"12"}` {
		t.Errorf("an address was created as %s", address)
	}
	for _, r := range f.requests {
		if strings.HasPrefix(r, "PUT") || strings.HasPrefix(r, "DELETE") {
			t.Errorf("a request that changes or removes: %s", r)
		}
	}
}

// What cannot be read or written is said: an attribute an object type
// lacks, with those it has; no mapping at all; a refusal, with how many
// were created before it and never the token.
func TestRefusals(t *testing.T) {
	f := newFake()
	c := client(t, f)
	ctx := context.Background()

	_, err := c.Read(ctx, Options{Mappings: []Mapping{{Kind: inventory.Name, TypeID: "12", Attribute: "Hostname"}}})
	if err == nil || !strings.Contains(err.Error(), `no attribute "Hostname"`) || !strings.Contains(err.Error(), "IP Address, Key") {
		t.Errorf("a missing attribute: %v", err)
	}
	if _, err := c.Read(ctx, Options{}); err == nil || !strings.Contains(err.Error(), "name_type") {
		t.Errorf("no mapping: %v", err)
	}
	if _, err := c.Read(ctx, Options{Mappings: []Mapping{{Kind: inventory.Name, TypeID: "11 OR 1=1"}}}); err == nil {
		t.Error("an object type that is not a number was read")
	}

	snap, err := c.Read(ctx, options())
	if err != nil {
		t.Fatal(err)
	}
	f.refuse = true
	n, err := c.Apply(ctx, []Create{{Kind: inventory.Name, Value: "new.acme.example"}}, snap, options())
	if err == nil || n != 0 || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "permission") ||
		strings.Contains(err.Error(), "tok") {
		t.Errorf("refused: %d, %v", n, err)
	}

	for name, err := range map[string]error{
		"no address": second(New("", Auth{Email: "a", Token: "t"})),
		"plain http": second(New("http://assets.example/v1", Auth{Email: "a", Token: "t"})),
		"no token":   second(New("https://assets.example/v1", Auth{Email: "a"})),
		"no email":   second(New("https://assets.example/v1", Auth{Token: "t"})),
	} {
		if err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func second[T any](_ T, err error) error { return err }

// A product's version and a certificate's expiry are read where the
// options name their attributes; the expiry as stored, not as shown.
func TestReadVersionAndExpiry(t *testing.T) {
	f := newFake()
	f.attrs["13"] = []map[string]any{{"id": "301", "name": "Name"}, {"id": "302", "name": "Version"}}
	f.attrs["14"] = []map[string]any{{"id": "401", "name": "Serial"}, {"id": "402", "name": "Valid to"}}
	f.objects["13"] = []map[string]any{{"id": "5", "label": "nginx", "attributes": []map[string]any{
		value("301", "nginx"), value("302", "1.18.0")}}}
	f.objects["14"] = []map[string]any{{"id": "6", "label": "0A:1B", "attributes": []map[string]any{
		value("401", "0A:1B"), {"objectTypeAttributeId": "402",
			"objectAttributeValues": []map[string]any{{"value": "2027-03-01", "displayValue": "01/Mar/27"}}}}}}
	opt := Options{Mappings: []Mapping{{Kind: inventory.Software, TypeID: "13"},
		{Kind: inventory.Certificate, TypeID: "14", Attribute: "Serial"}},
		VersionAttribute: "version", ExpiresAttribute: "Valid To"}
	snap, err := client(t, f).Read(context.Background(), opt)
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
	if by["software nginx"].Version != "1.18.0" || by["certificate a1b"].Expires.Format("2006-01-02") != "2027-03-01" {
		t.Errorf("version and expiry: %+v", inv.Items)
	}
}
