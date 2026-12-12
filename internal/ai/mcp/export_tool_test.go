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
	"github.com/owasp-amass/amass/v5/internal/attack"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// The export_findings tool gives a domain's findings as records, says it
// sent nothing, and refuses a subject it cannot find.
func TestExportFindingsTool(t *testing.T) {
	runner := ai.ToolRunner{Graph: namedGraph{graphtest.ServicesFixture()}, Limits: graph.DefaultLimits(),
		Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}
	server := httptest.NewServer(NewHTTPServer(runner, readerToken).Handler())
	defer server.Close()
	cs := connect(t, server.URL, readerToken, nil)

	text, isErr := call(t, cs, ToolExportFindings, map[string]any{"subject": "owasp.org"})
	if isErr {
		t.Fatal(text)
	}
	var out struct {
		Subject  string           `json:"subject"`
		Schema   string           `json:"schema"`
		Total    *int             `json:"total"`
		Note     string           `json:"note"`
		Findings []export.Finding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	if out.Subject != "owasp.org" || out.Schema != export.FindingSchema || out.Total == nil || out.Findings == nil ||
		!strings.Contains(out.Note, "nothing was sent") {
		t.Errorf("export_findings = %s", text)
	}
	for _, rec := range out.Findings {
		if rec.Schema != export.FindingSchema || rec.Subject != "owasp.org" || rec.Severity == "" {
			t.Errorf("record %+v", rec)
		}
	}

	if text, isErr := call(t, cs, ToolExportFindings, map[string]any{"subject": "missing.example"}); !isErr {
		t.Errorf("a missing subject: %s", text)
	}
}

// The answer gives the records most severe first up to the limit, counts
// them all by severity, says how many it left out, and names the lenses
// that could not be read.
func TestExportToolAnswer(t *testing.T) {
	c, err := attack.Rules()
	if err != nil {
		t.Fatal(err)
	}
	r := attack.Report{Root: graph.Asset{ID: "d", Type: "FQDN", Content: map[string]any{"name": "acme.example"}},
		Findings: []attack.Finding{
			{Lens: "contacts", Kind: "people", Count: 12},
			{Lens: "email", Kind: "no_dmarc", Targets: []attack.Target{{Type: "FQDN", Name: "acme.example"}}},
			{Lens: "unheard-of", Kind: "nothing", Count: 1},
		},
		Lenses: []attack.LensRun{{Lens: "vulnerable", Error: "no data"}}}
	at := time.Date(2026, 12, 12, 6, 0, 0, 0, time.UTC)

	all, err := exportToolAnswer(r, c, "", exportToolDefault, at)
	if err != nil {
		t.Fatal(err)
	}
	records, _ := all["findings"].([]export.Finding)
	if len(records) != 3 || all["total"] != 3 || all["more"] != nil || all["lenses_not_read"] == nil {
		t.Fatalf("all = %+v", all)
	}
	// a finding no rule reads is information, and comes last
	if last := records[2]; last.Lens != "unheard-of" || last.Severity != export.SeverityInfo ||
		records[0].Severity == export.SeverityInfo {
		t.Errorf("order: %+v", records)
	}

	one, err := exportToolAnswer(r, c, "", 1, at)
	if err != nil {
		t.Fatal(err)
	}
	if given, _ := one["findings"].([]export.Finding); len(given) != 1 || one["total"] != 3 ||
		!strings.Contains(one["more"].(string), "2 less severe") {
		t.Errorf("one = %+v", one)
	}

	none, err := exportToolAnswer(attack.Report{Root: r.Root}, c, "high", exportToolDefault, at)
	if err != nil {
		t.Fatal(err)
	}
	if given, ok := none["findings"].([]export.Finding); !ok || given == nil || len(given) != 0 {
		t.Errorf("no findings must be an empty list, not null: %+v", none)
	}
	if _, err := exportToolAnswer(r, c, "critical", 1, at); err == nil {
		t.Error("an unknown severity was accepted")
	}
}

// The export_changes tool gives a domain's changes as records, says it sent
// nothing, and refuses a subject it cannot find.
func TestExportChangesTool(t *testing.T) {
	runner := ai.ToolRunner{Graph: namedGraph{graphtest.ServicesFixture()}, Limits: graph.DefaultLimits(),
		Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}
	server := httptest.NewServer(NewHTTPServer(runner, readerToken).Handler())
	defer server.Close()
	cs := connect(t, server.URL, readerToken, nil)

	text, isErr := call(t, cs, ToolExportChanges, map[string]any{"subject": "owasp.org", "since_days": 7})
	if isErr {
		t.Fatal(text)
	}
	var out struct {
		Subject string          `json:"subject"`
		Schema  string          `json:"schema"`
		Since   string          `json:"since"`
		Total   *int            `json:"total"`
		Note    string          `json:"note"`
		Changes []export.Change `json:"changes"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	if out.Subject != "owasp.org" || out.Schema != export.ChangeSchema || out.Since == "" || out.Total == nil ||
		out.Changes == nil || !strings.Contains(out.Note, "nothing was sent") {
		t.Errorf("export_changes = %s", text)
	}
	if text, isErr := call(t, cs, ToolExportChanges, map[string]any{"subject": "missing.example"}); !isErr {
		t.Errorf("a missing subject: %s", text)
	}
}

// The answer gives the records up to the limit, counts them all by change,
// says how many it left out and when the lens stopped early.
func TestExportChangesAnswer(t *testing.T) {
	since := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	host := func(id string) graph.Asset {
		return graph.Asset{ID: id, Type: "FQDN", Content: map[string]any{"name": id + ".acme.example"}}
	}
	r := lens.ChangesReport{Root: graph.Asset{ID: "d", Type: "FQDN", Content: map[string]any{"name": "acme.example"}},
		Since: since, LastSeen: since.AddDate(0, 0, 9), Truncated: true, Reason: "database read limit",
		All: []lens.Change{
			{Kind: lens.ChangeNewAssets, Key: "FQDN", Asset: host("vpn")},
			{Kind: lens.ChangeQuietAssets, Key: "FQDN", Asset: host("old")},
			{Kind: lens.ChangeNewRelations, Key: "dns", Asset: host("www"), To: host("cdn"), Label: "dns_record"},
		}}
	at := since.AddDate(0, 0, 11)

	all := exportChangesAnswer(r, exportToolDefault, at)
	records, _ := all["changes"].([]export.Change)
	by, _ := all["by_change"].(map[string]int)
	if len(records) != 3 || all["total"] != 3 || all["more"] != nil || all["partial"] == nil ||
		all["nothing_quiet"] != nil || by[export.ChangeNew] != 2 || by[export.ChangeQuiet] != 1 ||
		all["since"] != "2026-11-01T00:00:00Z" {
		t.Fatalf("all = %+v", all)
	}
	one := exportChangesAnswer(r, 1, at)
	if given, _ := one["changes"].([]export.Change); len(given) != 1 || !strings.Contains(one["more"].(string), "2 more") {
		t.Errorf("one = %+v", one)
	}

	// a subject no enumeration has seen since says so, with an empty list
	none := exportChangesAnswer(lens.ChangesReport{Root: r.Root, Since: since, LastSeen: since.AddDate(0, 0, -3)},
		exportToolDefault, at)
	if given, ok := none["changes"].([]export.Change); !ok || given == nil || len(given) != 0 ||
		none["nothing_quiet"] == nil {
		t.Errorf("none = %+v", none)
	}
}
