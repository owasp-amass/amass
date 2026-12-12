// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package netbox

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/inventory"
)

// fake is a NetBox that keeps lists of objects, gives them a page at a
// time, and records what it is asked.
type fake struct {
	mu       sync.Mutex
	lists    map[string][]map[string]any
	requests []string
	auth     []string
	nextID   int
	refuse   string
	pageMax  int
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/api/")
	f.requests = append(f.requests, r.Method+" "+path)
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	if f.refuse != "" && r.Method+" "+path == f.refuse {
		http.Error(w, `{"detail":"You do not have permission to perform this action."}`, http.StatusForbidden)
		return
	}
	switch r.Method {
	case http.MethodGet:
		all := f.lists[path]
		if slug := r.URL.Query().Get("slug"); slug != "" {
			var kept []map[string]any
			for _, o := range all {
				if o["slug"] == slug {
					kept = append(kept, o)
				}
			}
			all = kept
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		if f.pageMax > 0 && limit > f.pageMax {
			limit = f.pageMax
		}
		page := []map[string]any{}
		if offset < len(all) {
			page = all[offset:min(offset+limit, len(all))]
		}
		// a real NetBox names the next page by an address of its own,
		// which the client must not follow
		_ = json.NewEncoder(w).Encode(map[string]any{"count": len(all), "next": "https://elsewhere.example/api/",
			"results": page})
	case http.MethodPost, http.MethodPatch:
		body, _ := io.ReadAll(r.Body)
		var many []map[string]any
		if json.Unmarshal(body, &many) != nil {
			var one map[string]any
			_ = json.Unmarshal(body, &one)
			many = []map[string]any{one}
		}
		for _, o := range many {
			if r.Method == http.MethodPatch {
				for _, have := range f.lists[path] {
					if have["id"] == o["id"] {
						have["dns_name"] = o["dns_name"]
					}
				}
				continue
			}
			f.nextID++
			o["id"] = float64(f.nextID)
			f.lists[path] = append(f.lists[path], o)
		}
		w.WriteHeader(http.StatusCreated)
		if len(many) == 1 {
			_ = json.NewEncoder(w).Encode(many[0])
			return
		}
		_ = json.NewEncoder(w).Encode(many)
	}
}

func newFake() *fake {
	return &fake{nextID: 100, pageMax: 2, lists: map[string][]map[string]any{
		pathAddresses: {
			{"id": 1.0, "address": "198.51.100.7/24", "dns_name": "", "vrf": nil,
				"status": map[string]any{"value": "active", "label": "Active"},
				"tenant": map[string]any{"id": 3.0, "name": "Acme Example"},
				"url":    "https://netbox.example/api/ipam/ip-addresses/1/"},
			{"id": 2.0, "address": "198.51.100.8/24", "dns_name": "kept.acme.example", "vrf": nil,
				"status": map[string]any{"value": "deprecated"}},
			{"id": 3.0, "address": "198.51.100.9/24", "dns_name": "", "vrf": map[string]any{"id": 5.0, "name": "lab"},
				"status": map[string]any{"value": "active"}},
		},
		pathPrefixes: {{"id": 10.0, "prefix": "198.51.100.0/24", "status": map[string]any{"value": "active"}}},
		pathASNs:     {{"id": 20.0, "asn": 64496.0}},
		pathTags:     {},
	}}
}

func held() inventory.Held {
	return inventory.Held{
		Networks: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/28")},
		Items: []inventory.Item{
			{Kind: inventory.Name, Key: "www.acme.example", Addresses: []string{"198.51.100.7", "192.0.2.50"}},
			{Kind: inventory.Name, Key: "app.acme.example", Addresses: []string{"198.51.100.7"}},
			{Kind: inventory.Name, Key: "new.acme.example", Addresses: []string{"198.51.100.8", "203.0.113.5"}},
			{Kind: inventory.Name, Key: "lab.acme.example", Addresses: []string{"198.51.100.9"}},
			{Kind: inventory.Name, Key: "cdn.acme.example", Addresses: []string{"192.0.2.50"}},
			{Kind: inventory.Address, Key: "198.51.100.7"},
			{Kind: inventory.Address, Key: "198.51.100.8"},
			{Kind: inventory.Address, Key: "198.51.100.9"},
			{Kind: inventory.Address, Key: "203.0.113.5"},
			{Kind: inventory.Address, Key: "2001:db8::5"},
			{Kind: inventory.Address, Key: "192.0.2.50", Derived: true},
			{Kind: inventory.Network, Key: "198.51.100.0/24"},
			{Kind: inventory.Network, Key: "203.0.113.0/28"},
			{Kind: inventory.ASN, Key: "64496"},
			{Kind: inventory.ASN, Key: "64500"},
		},
	}
}

// What Amass holds becomes addresses with their network's length and the
// first name that points at each, networks and autonomous systems; a
// provider's address is left out, and a name with no address of the
// subject's is counted.
func TestWanted(t *testing.T) {
	p := Wanted(held())
	got := map[string]string{}
	for _, a := range p.Addresses {
		got[a.Address] = a.DNSName
	}
	want := map[string]string{"198.51.100.7/24": "app.acme.example", "198.51.100.8/24": "new.acme.example",
		"198.51.100.9/24": "lab.acme.example", "203.0.113.5/28": "new.acme.example", "2001:db8::5/128": ""}
	if len(got) != len(want) {
		t.Fatalf("addresses: %v", got)
	}
	for address, name := range want {
		if got[address] != name {
			t.Errorf("%s has name %q, want %q", address, got[address], name)
		}
	}
	if strings.Join(p.Prefixes, " ") != "198.51.100.0/24 203.0.113.0/28" || strings.Join(p.ASNs, " ") != "64496 64500" ||
		p.Unplaced != 1 {
		t.Errorf("plan: %+v", p)
	}
}

// NetBox is read a page at a time from the address given, never from the
// one it names; what it holds reads as an inventory; and the token is sent
// as its kind is sent.
func TestReadAndInventory(t *testing.T) {
	f := newFake()
	srv := httptest.NewServer(f)
	defer srv.Close()

	c, err := New(srv.URL+"/api/", "nbt_abc.def")
	if err != nil {
		t.Fatal(err)
	}
	snap, err := c.Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.addresses) != 3 || !snap.prefixes["198.51.100.0/24"] || !snap.asns["64496"] {
		t.Errorf("snapshot: %+v", snap)
	}
	// three addresses two a page are two requests
	if n := count(f.requests, "GET "+pathAddresses); n != 2 {
		t.Errorf("%d requests for the addresses: %v", n, f.requests)
	}
	for _, a := range f.auth {
		if a != "Bearer nbt_abc.def" {
			t.Fatalf("authorization %q", a)
		}
	}

	inv, err := snap.Inventory()
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]inventory.Item{}
	for _, it := range inv.Items {
		by[string(it.Kind)+" "+it.Key] = it
	}
	if a := by["address 198.51.100.7"]; a.Owner != "Acme Example" || a.Statuses[0] != "active" {
		t.Errorf("an address: %+v", a)
	}
	if n := by["name kept.acme.example"]; len(n.Addresses) != 1 || n.Statuses[0] != "deprecated" {
		t.Errorf("a name: %+v", n)
	}
	if _, ok := by["network 198.51.100.0/24"]; !ok || by["asn 64496"].Key == "" || len(inv.Items) != 6 {
		t.Errorf("inventory: %v", by)
	}
	for key := range by {
		if strings.HasPrefix(key, "url ") {
			t.Errorf("NetBox's own address was read as an asset: %s", key)
		}
	}

	old, _ := New(srv.URL, "0123456789abcdef")
	if old.authorization() != "Token 0123456789abcdef" {
		t.Errorf("an older token is sent as %q", old.authorization())
	}
}

func count(list []string, want string) int {
	n := 0
	for _, s := range list {
		if s == want {
			n++
		}
	}
	return n
}

// Against what NetBox holds, only what it lacks is created, and a DNS name
// is set only on a record in the global table that has none. Applied, the
// tag is made once, what is created carries it, and nothing else changes.
func TestMissingAndApply(t *testing.T) {
	f := newFake()
	srv := httptest.NewServer(f)
	defer srv.Close()
	ctx := context.Background()
	c, _ := New(srv.URL, "nbt_abc.def")

	snap, err := c.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p := Wanted(held()).Missing(snap)
	if len(p.Addresses) != 2 || p.Addresses[0].Address != "2001:db8::5/128" || p.Addresses[1].Address != "203.0.113.5/28" ||
		strings.Join(p.Prefixes, " ") != "203.0.113.0/28" || strings.Join(p.ASNs, " ") != "64500" {
		t.Fatalf("missing: %+v", p)
	}
	if len(p.Fills) != 1 || p.Fills[0].ID != 1 || p.Fills[0].DNSName != "app.acme.example" {
		t.Fatalf("fills: %+v", p.Fills)
	}

	before := len(f.requests)
	res, err := c.Apply(ctx, p, Options{Tag: DefaultTag, RIR: "ARIN", Description: DefaultDescription})
	if err != nil {
		t.Fatal(err)
	}
	if res.Addresses != 2 || res.Prefixes != 1 || res.ASNs != 1 || res.Fills != 1 || !res.TagCreated {
		t.Errorf("result: %+v", res)
	}
	if len(f.lists[pathTags]) != 1 || f.lists[pathTags][0]["slug"] != "amass" {
		t.Errorf("tags: %v", f.lists[pathTags])
	}
	made := f.lists[pathAddresses][len(f.lists[pathAddresses])-1]
	if made["address"] != "203.0.113.5/28" || made["dns_name"] != "new.acme.example" || made["status"] != "active" ||
		made["description"] != DefaultDescription || made["tags"] == nil {
		t.Errorf("created: %v", made)
	}
	asn := f.lists[pathASNs][1]
	if asn["asn"] != 64500.0 || asn["rir"].(map[string]any)["name"] != "ARIN" {
		t.Errorf("an autonomous system: %v", asn)
	}
	if f.lists[pathAddresses][0]["dns_name"] != "app.acme.example" ||
		f.lists[pathAddresses][1]["dns_name"] != "kept.acme.example" || f.lists[pathAddresses][2]["dns_name"] != "" {
		t.Errorf("DNS names: %v", f.lists[pathAddresses][:3])
	}
	for _, r := range f.requests[before:] {
		if strings.HasPrefix(r, "DELETE") || strings.HasPrefix(r, "PUT") {
			t.Errorf("a request that removes or replaces: %s", r)
		}
	}

	// done again, there is nothing left to do, and the tag is not made again
	snap, _ = c.Read(ctx)
	again := Wanted(held()).Missing(snap)
	if len(again.Addresses)+len(again.Prefixes)+len(again.ASNs)+len(again.Fills) != 0 {
		t.Errorf("a second run would still act: %+v", again)
	}

	// without a registry named, autonomous systems are left out
	res, err = c.Apply(ctx, Plan{ASNs: []string{"64501"}}, Options{Tag: DefaultTag})
	if err != nil || res.ASNs != 0 || res.TagCreated {
		t.Errorf("no registry: %+v, %v", res, err)
	}
}

// A refusal stops the work, says what was done before it and what NetBox
// said, and never repeats the token.
func TestApplyRefused(t *testing.T) {
	f := newFake()
	f.refuse = "POST " + pathPrefixes
	srv := httptest.NewServer(f)
	defer srv.Close()
	c, _ := New(srv.URL, "nbt_secret.value")

	p := Plan{Addresses: []NewAddress{{Address: "203.0.113.5/28"}}, Prefixes: []string{"203.0.113.0/28"},
		Fills: []Fill{{ID: 1, DNSName: "app.acme.example"}}}
	res, err := c.Apply(context.Background(), p, Options{})
	if err == nil || res.Addresses != 1 || res.Prefixes != 0 || res.Fills != 0 ||
		!strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "permission") ||
		strings.Contains(err.Error(), "secret") {
		t.Errorf("refused: %+v, %v", res, err)
	}
	if f.lists[pathAddresses][0]["dns_name"] != "" {
		t.Error("work went on after the refusal")
	}
}

// The import files are the columns NetBox's import reads; autonomous
// systems need a registry, and a tag is written only when asked.
func TestWriteFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "netbox")
	p := Wanted(held())
	files, err := WriteFiles(dir, p, Options{Description: DefaultDescription})
	if err != nil || len(files) != 2 {
		t.Fatalf("files %v, %v", files, err)
	}
	rows := readCSV(t, filepath.Join(dir, FileAddresses))
	if strings.Join(rows[0], ",") != "address,status,dns_name,description" || len(rows) != 6 ||
		strings.Join(rows[1], ",") != "198.51.100.7/24,active,app.acme.example,"+DefaultDescription {
		t.Errorf("addresses: %v", rows)
	}
	// only its owner reads it, where the system keeps such a mode (Windows
	// keeps none: every file there reports the same one)
	info, err := os.Stat(filepath.Join(dir, FileAddresses))
	if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Errorf("the file's mode: %v, %v", info, err)
	}

	files, err = WriteFiles(dir, p, Options{RIR: "ARIN", Tag: "amass", TagInFiles: true})
	if err != nil || len(files) != 3 {
		t.Fatalf("files %v, %v", files, err)
	}
	if rows := readCSV(t, filepath.Join(dir, FileASNs)); strings.Join(rows[0], ",") != "asn,rir,description,tags" ||
		strings.Join(rows[1], ",") != "64496,ARIN,,amass" {
		t.Errorf("autonomous systems: %v", rows)
	}
	if rows := readCSV(t, filepath.Join(dir, FilePrefixes)); rows[0][3] != "tags" || rows[2][0] != "203.0.113.0/28" {
		t.Errorf("prefixes: %v", rows)
	}
}

func readCSV(t *testing.T, path string) [][]string {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	rows, err := csv.NewReader(file).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// A client needs an address a token is safe on, and a token.
func TestNew(t *testing.T) {
	for name, err := range map[string]error{
		"no address":     second(New("", "t")),
		"plain http":     second(New("http://netbox.example", "t")),
		"no token":       second(New("https://netbox.example", " ")),
		"not an address": second(New("netbox", "t")),
	} {
		if err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	c, err := New("https://netbox.example/api/", "t")
	if err != nil || c.base != "https://netbox.example" {
		t.Errorf("client %+v, %v", c, err)
	}
}

func second[T any](_ T, err error) error { return err }
