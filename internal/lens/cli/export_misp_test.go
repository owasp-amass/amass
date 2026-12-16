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

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/misp"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// fakeMISPInstance is a MISP that holds what it is given.
type fakeMISPInstance struct {
	events []misp.Event
	held   bool
}

func (f *fakeMISPInstance) Put(_ context.Context, e misp.Event) (misp.Result, error) {
	f.events = append(f.events, e)
	res := misp.Result{Created: !f.held, EventID: "42", Attributes: len(e.Event.Attribute)}
	f.held = true
	return res, nil
}

// The subject's assets and findings are one MISP event, with nothing
// marked for detection; it is written, or put into MISP: created once and
// updated after.
func TestExportMISP(t *testing.T) {
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	root := g.Assets["owasp.org"]
	ctx := context.Background()

	var out, errout bytes.Buffer
	d := delivery{format: export.FormatJSONL, out: &out, errout: &errout}
	if err := exportMISP(ctx, g, catalog, root, exportRequest{operation: "export-misp", tlp: "green"}, d); err != nil {
		t.Fatal(err)
	}
	var event misp.Event
	if err := json.Unmarshal(out.Bytes(), &event); err != nil {
		t.Fatalf("the event does not read: %v\n%s", err, out.String())
	}
	b := event.Event
	if b.UUID != misp.EventUUID("owasp.org") || b.Distribution != "0" || b.Published || len(b.Tag) != 1 ||
		b.Tag[0].Name != "tlp:green" || len(b.Attribute) < 4 {
		t.Fatalf("event %+v", b)
	}
	types := map[string]bool{}
	for _, a := range b.Attribute {
		if a.ToIDS {
			t.Errorf("an attribute is marked for detection: %+v", a)
		}
		types[a.Type] = true
	}
	if !types["hostname"] || !types["ip-dst"] {
		t.Errorf("types %v", types)
	}

	// into MISP, with who it reaches from the settings
	inst := &fakeMISPInstance{}
	out.Reset()
	d = delivery{format: export.FormatJSONL, to: misp.Name, out: &out, errout: &errout,
		path: filepath.Join(t.TempDir(), "event.json")}
	req := exportRequest{operation: "export-misp", misp: inst, mispOpt: misp.Options{Distribution: misp.ThisCommunity}}
	for range 2 {
		if err := exportMISP(ctx, g, catalog, root, req, d); err != nil {
			t.Fatal(err)
		}
	}
	if len(inst.events) != 2 || inst.events[0].Event.Distribution != "1" ||
		!strings.Contains(out.String(), "Created MISP event 42") || !strings.Contains(out.String(), "Updated MISP event 42") ||
		!strings.Contains(out.String(), "none marked for detection") {
		t.Errorf("printed %q", out.String())
	}
	if data, err := os.ReadFile(d.path); err != nil || !strings.Contains(string(data), `"to_ids": false`) {
		t.Errorf("the copy kept: %v", err)
	}

	if err := exportMISP(ctx, g, catalog, root, exportRequest{operation: "export-misp", include: "people"}, d); err == nil {
		t.Error("a part that is not one was taken")
	}
}

// A MISP event goes to a file or to MISP, and nothing else goes to MISP.
func TestExportMISPRequest(t *testing.T) {
	ok := func(req exportRequest, d delivery) error { return req.check(d) }
	for name, err := range map[string]error{
		"an event to a SIEM": ok(exportRequest{operation: "export-misp"}, delivery{to: "splunk", format: export.FormatJSONL}),
		"an event as CSV":    ok(exportRequest{operation: "export-misp"}, delivery{format: export.FormatCSV}),
		"findings to MISP":   ok(exportRequest{operation: "export-findings"}, delivery{to: misp.Name, format: export.FormatJSONL}),
		"a bundle to MISP":   ok(exportRequest{operation: "export-stix"}, delivery{to: misp.Name, format: export.FormatJSONL}),
		"a mark unknown":     ok(exportRequest{operation: "export-misp", tlp: "purple"}, delivery{format: "json"}),
		"a part unknown":     ok(exportRequest{operation: "export-misp", include: "people"}, delivery{format: "json"}),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
	for name, err := range map[string]error{
		"an event":                ok(exportRequest{operation: "export-misp"}, delivery{format: export.FormatJSONL}),
		"an event to MISP, green": ok(exportRequest{operation: "export-misp", tlp: "green"}, delivery{to: "MISP", format: "json"}),
		"the assets alone":        ok(exportRequest{operation: "export-misp", include: "assets"}, delivery{format: "json"}),
	} {
		if err != nil {
			t.Errorf("%s was refused: %v", name, err)
		}
	}
}

// MISP is read from the configuration and its key from the store or the
// environment, never from a flag; who the event reaches is checked first.
func TestMISPInstance(t *testing.T) {
	cfg := config.NewConfig()
	none := func(string) (string, bool) { return "", false }
	if _, err := newMISPInstance(cfg, nil, none, nil); err == nil || !strings.Contains(err.Error(), "lacks url") {
		t.Errorf("no settings: %v", err)
	}
	cfg.Options[config.ExportOption] = map[string]interface{}{
		"misp": map[string]interface{}{"url": "https://misp.acme.example", "distribution": "4"},
	}
	if _, err := newMISPInstance(cfg, nil, none, []string{"AMASS_SECRET_MISP_APIKEY=k"}); err == nil ||
		!strings.Contains(err.Error(), "sharing_group") {
		t.Errorf("a sharing group with no ID: %v", err)
	}
	cfg.Options[config.ExportOption] = map[string]interface{}{
		"misp": map[string]interface{}{"url": "https://misp.acme.example"},
	}
	if _, err := newMISPInstance(cfg, nil, none, nil); err == nil ||
		!strings.Contains(err.Error(), "amass secrets set -set export MISP apikey") {
		t.Errorf("no key: %v", err)
	}
	if _, err := newMISPInstance(cfg, nil, none, []string{"AMASS_SECRET_MISP_APIKEY=k"}); err != nil {
		t.Errorf("a key in the environment: %v", err)
	}
	cfg.Options[config.ExportOption] = map[string]interface{}{
		"misp": map[string]interface{}{"url": "https://misp.acme.example", "org": "x"},
	}
	if _, err := newMISPInstance(cfg, nil, none, []string{"AMASS_SECRET_MISP_APIKEY=k"}); err == nil ||
		!strings.Contains(err.Error(), "options.export.misp accepts") {
		t.Errorf("a setting MISP does not have: %v", err)
	}
}
