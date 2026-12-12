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
	"github.com/owasp-amass/amass/v5/internal/export/stix"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// The export_stix tool gives a domain's assets and findings as a STIX
// bundle marked TLP:AMBER, the assets alone or another mark when asked,
// says it sent nothing, and refuses a subject it cannot find.
func TestExportSTIXTool(t *testing.T) {
	runner := ai.ToolRunner{Graph: namedGraph{graphtest.ServicesFixture()}, Limits: graph.DefaultLimits(),
		Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}
	server := httptest.NewServer(NewHTTPServer(runner, readerToken).Handler())
	defer server.Close()
	cs := connect(t, server.URL, readerToken, nil)

	var out struct {
		Subject string         `json:"subject"`
		Version string         `json:"spec_version"`
		Total   int            `json:"total"`
		ByType  map[string]int `json:"by_type"`
		Note    string         `json:"note"`
		More    string         `json:"more"`
		Bundle  stix.Bundle    `json:"bundle"`
	}
	text, isErr := call(t, cs, ToolExportSTIX, map[string]any{"subject": "owasp.org", "limit": 500})
	if isErr {
		t.Fatal(text)
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	if out.Subject != "owasp.org" || out.Version != "2.1" || out.Total == 0 || out.Total != len(out.Bundle.Objects) ||
		out.More != "" || out.Bundle.Type != "bundle" || out.ByType["domain-name"] < 3 || out.ByType["report"] != 1 ||
		out.ByType["relationship"] == 0 || !strings.Contains(out.Note, "nothing was sent") {
		t.Errorf("export_stix = %s", text)
	}
	amber := false
	for _, o := range out.Bundle.Objects {
		amber = amber || (o.Type == "marking-definition" && o.Name == "TLP:AMBER")
	}
	if !amber || strings.Contains(text, "Shared Person") {
		t.Errorf("the bundle is not marked TLP:AMBER, or names a person: %s", text)
	}

	text, isErr = call(t, cs, ToolExportSTIX, map[string]any{"subject": "owasp.org", "include": "assets",
		"tlp": "green", "limit": 5})
	if isErr {
		t.Fatal(text)
	}
	// a map is added to when it is read into again, so the counts start anew
	out.Bundle, out.More, out.ByType = stix.Bundle{}, "", nil
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Bundle.Objects) != 5 || out.Total <= 5 || !strings.Contains(out.More, "not whole") ||
		out.ByType["note"] != 0 || out.Bundle.Objects[0].Name != "TLP:GREEN" {
		t.Errorf("the assets alone, five objects: %s", text)
	}

	if text, isErr := call(t, cs, ToolExportSTIX, map[string]any{"subject": "missing.example"}); !isErr {
		t.Errorf("a missing subject: %s", text)
	}
}

// The answer counts the whole bundle, gives its objects up to the limit,
// and says when there is nothing to give and when the lens stopped early.
func TestExportSTIXAnswer(t *testing.T) {
	in := stix.Input{Subject: "acme.example", SubjectType: "FQDN", Assets: []export.Asset{
		{Kind: "name", Asset: "www.acme.example", AssetType: "FQDN", Addresses: []string{"198.51.100.10"}},
		{Kind: "address", Asset: "203.0.113.11", AssetType: "IPAddress"}}}
	opt := stix.Options{At: time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC)}
	out, err := exportSTIXAnswer(in, opt, 100, "The lens stopped early (database read limit).")
	if err != nil {
		t.Fatal(err)
	}
	bundle := out["bundle"].(stix.Bundle)
	if out["total"] != len(bundle.Objects) || out["by_type"].(map[string]int)["ipv4-addr"] != 2 || out["more"] != nil ||
		out["empty"] != nil || !strings.Contains(out["partial"].(string), "read limit") {
		t.Errorf("answer %v", out)
	}
	cut, err := exportSTIXAnswer(in, opt, 3, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(cut["bundle"].(stix.Bundle).Objects) != 3 || cut["total"] != out["total"] || cut["more"] == nil ||
		cut["partial"] != nil {
		t.Errorf("cut short: %v", cut)
	}
	empty, err := exportSTIXAnswer(stix.Input{Subject: "acme.example", SubjectType: "FQDN"}, opt, 100, "")
	if err != nil || empty["empty"] == nil {
		t.Errorf("nothing held: %v, %v", empty, err)
	}
	if _, err := exportSTIXAnswer(in, stix.Options{TLP: "purple"}, 100, ""); err == nil {
		t.Error("a mark that is not one was accepted")
	}
	if _, err := exportSTIXAnswer(in, stix.Options{Include: "people"}, 100, ""); err == nil {
		t.Error("a part that is not one was accepted")
	}
}
