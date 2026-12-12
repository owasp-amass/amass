// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/inventory"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// The export_inventory tool gives a domain's assets as records, of one
// kind when one is asked for, says it sent nothing, and refuses a subject
// it cannot find.
func TestExportInventoryTool(t *testing.T) {
	runner := ai.ToolRunner{Graph: namedGraph{graphtest.ServicesFixture()}, Limits: graph.DefaultLimits(),
		Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}
	server := httptest.NewServer(NewHTTPServer(runner, readerToken).Handler())
	defer server.Close()
	cs := connect(t, server.URL, readerToken, nil)

	var out struct {
		Subject string         `json:"subject"`
		Schema  string         `json:"schema"`
		Total   int            `json:"total"`
		ByKind  map[string]int `json:"by_kind"`
		Note    string         `json:"note"`
		Assets  []export.Asset `json:"assets"`
	}
	text, isErr := call(t, cs, ToolExportInventory, map[string]any{"subject": "owasp.org"})
	if isErr {
		t.Fatal(text)
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	if out.Subject != "owasp.org" || out.Schema != export.AssetSchema || out.Total == 0 || out.Total != len(out.Assets) ||
		out.ByKind["name"] < 3 || out.ByKind["service"] == 0 || !strings.Contains(out.Note, "nothing was sent") {
		t.Errorf("export_inventory = %s", text)
	}

	text, isErr = call(t, cs, ToolExportInventory, map[string]any{"subject": "owasp.org", "kind": "service"})
	if isErr {
		t.Fatal(text)
	}
	out.Assets = nil
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Assets) == 0 || out.Total != len(out.Assets) || out.ByKind["name"] < 3 {
		t.Errorf("services = %s", text)
	}
	for _, rec := range out.Assets {
		if rec.Kind != "service" || rec.AssetType != "Service" || !strings.Contains(rec.Asset, ":") {
			t.Errorf("a service's record: %+v", rec)
		}
	}

	if text, isErr := call(t, cs, ToolExportInventory, map[string]any{"subject": "missing.example"}); !isErr {
		t.Errorf("a missing subject: %s", text)
	}
}

// The answer gives the records of the kind asked for up to the limit,
// counts everything held by kind, leaves out what the subject does not
// hold, and says when the lens stopped early.
func TestExportInventoryAnswer(t *testing.T) {
	r := lens.InventoryReport{Root: graph.Asset{ID: "d", Type: "FQDN", Content: map[string]any{"name": "acme.example"}},
		Truncated: true, Reason: "database read limit",
		Held: inventory.Held{Owners: []string{"Acme Example"}, Items: []inventory.Item{
			{Kind: inventory.Name, Key: "acme.example", Label: "acme.example", Type: "FQDN", ID: "d"},
			{Kind: inventory.Name, Key: "www.acme.example", Label: "www.acme.example", Type: "FQDN", ID: "w",
				Addresses: []string{"198.51.100.7"}},
			{Kind: inventory.Address, Key: "198.51.100.7", Label: "198.51.100.7", Type: "IPAddress", ID: "a",
				Derived: true},
			{Kind: inventory.Certificate, Key: "a1b", Label: "0a1b", Type: "TLSCertificate", ID: "c"},
		}}}
	at := time.Date(2026, 12, 12, 6, 0, 0, 0, time.UTC)

	all, err := exportInventoryAnswer(r, "", exportToolDefault, at)
	if err != nil {
		t.Fatal(err)
	}
	records, _ := all["assets"].([]export.Asset)
	by, _ := all["by_kind"].(map[string]int)
	if len(records) != 3 || all["total"] != 3 || by["name"] != 2 || by["address"] != 0 || all["more"] != nil ||
		all["partial"] == nil || records[1].Owner != "Acme Example" || records[1].Addresses[0] != "198.51.100.7" {
		t.Fatalf("all = %+v", all)
	}

	one, err := exportInventoryAnswer(r, " Name ", 1, at)
	if err != nil {
		t.Fatal(err)
	}
	if given, _ := one["assets"].([]export.Asset); len(given) != 1 || one["total"] != 2 ||
		!strings.Contains(one["more"].(string), "1 more") {
		t.Errorf("one = %+v", one)
	}

	none, err := exportInventoryAnswer(r, "bucket", exportToolDefault, at)
	if err != nil {
		t.Fatal(err)
	}
	if given, ok := none["assets"].([]export.Asset); !ok || given == nil || len(given) != 0 {
		t.Errorf("no assets of a kind must be an empty list, not null: %+v", none)
	}
	if _, err := exportInventoryAnswer(r, "person", exportToolDefault, at); err == nil {
		t.Error("a kind that is not one was accepted")
	}
}
