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
	"github.com/owasp-amass/amass/v5/internal/export/stix"
	"github.com/owasp-amass/amass/v5/internal/export/taxii"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// fakePusher takes a bundle's objects as a TAXII server would.
type fakePusher struct {
	objects []json.RawMessage
}

func (f *fakePusher) Add(_ context.Context, objects []json.RawMessage) (taxii.Result, error) {
	f.objects = append(f.objects, objects...)
	return taxii.Result{Sent: len(objects), Requests: 1, Stored: len(objects) - 1, Refused: 1,
		Reasons: []string{"note--1: not wanted"}}, nil
}

// amass export stix writes a stored domain's assets and findings as one
// STIX 2.1 bundle, marked TLP:AMBER unless another mark is named: names
// that resolve to their addresses, addresses and networks that belong to
// the autonomous system announcing them, services, and a report that
// gathers them. It can hold the assets or the findings alone, goes to a
// file only its owner reads or to a TAXII server, and names no person.
func TestExportSTIX(t *testing.T) {
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	root := g.Assets["owasp.org"]
	ctx := context.Background()

	var out, errout bytes.Buffer
	d := delivery{format: export.FormatJSONL, out: &out, errout: &errout}
	if err := exportSTIX(ctx, g, catalog, root, exportRequest{operation: "export-stix"}, d); err != nil {
		t.Fatal(err)
	}
	var bundle stix.Bundle
	if err := json.Unmarshal(out.Bytes(), &bundle); err != nil {
		t.Fatalf("the bundle does not read: %v\n%s", err, out.String())
	}
	counts := bundle.Counts()
	if bundle.Type != "bundle" || counts["domain-name"] < 3 || counts["infrastructure"] == 0 || counts["report"] != 1 ||
		counts["marking-definition"] != 1 || counts["identity"] < 2 || counts["autonomous-system"] < 2 {
		t.Errorf("the bundle holds %v", counts)
	}
	by := map[string]stix.Object{}
	for _, o := range bundle.Objects {
		by[o.ID] = o
	}
	relations := map[string]bool{}
	for _, o := range bundle.Objects {
		if o.Type == "relationship" {
			from, to := by[o.SourceRef], by[o.TargetRef]
			relations[from.Value+" "+o.RelationshipType+" "+to.Value+to.Name] = true
			if to.Type == "autonomous-system" {
				relations[from.Value+" "+o.RelationshipType+" AS"] = true
			}
		}
		if o.Type != "marking-definition" && (len(o.ObjectMarkingRefs) != 1 ||
			by[o.ObjectMarkingRefs[0]].Name != "TLP:AMBER") {
			t.Errorf("%s is not marked TLP:AMBER", o.ID)
		}
	}
	for _, want := range []string{"www.owasp.org resolves-to 151.101.1.1", "203.0.113.11 belongs-to AS",
		"203.0.113.0/24 belongs-to AS", "151.101.1.1 belongs-to AS", "www.owasp.org related-to OWASP Foundation"} {
		if !relations[want] {
			t.Errorf("the bundle does not say: %s", want)
		}
	}
	if relations["151.101.1.1 related-to OWASP Foundation"] {
		t.Error("an address the subject does not hold is attributed to it")
	}
	if strings.Contains(out.String(), "Shared Person") {
		t.Error("a person is named in the bundle")
	}

	// the assets alone, unmarked, to a file
	path := filepath.Join(t.TempDir(), "bundle.json")
	out.Reset()
	d = delivery{format: "json", path: path, out: &out, errout: &errout}
	req := exportRequest{operation: "export-stix", include: "assets", tlp: "none"}
	if err := exportSTIX(ctx, g, catalog, root, req, d); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Errorf("a bundle written to a file was also printed: %s", out.String())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var alone stix.Bundle
	if err := json.Unmarshal(data, &alone); err != nil {
		t.Fatal(err)
	}
	if c := alone.Counts(); c["note"] != 0 || c["marking-definition"] != 0 || c["domain-name"] < 3 {
		t.Errorf("the assets alone, unmarked: %v", c)
	}

	// to a TAXII server: every object, and what the server said of them
	push := &fakePusher{}
	out.Reset()
	errout.Reset()
	d = delivery{format: export.FormatJSONL, to: taxii.Name, out: &out, errout: &errout}
	if err := exportSTIX(ctx, g, catalog, root, exportRequest{operation: "export-stix", push: push}, d); err != nil {
		t.Fatal(err)
	}
	if len(push.objects) != len(bundle.Objects) || !strings.Contains(out.String(), "to taxii in 1 requests") ||
		!strings.Contains(out.String(), "1 refused") || !strings.Contains(errout.String(), "Refused: note--1") {
		t.Errorf("%d of %d objects sent; printed %q and %q", len(push.objects), len(bundle.Objects), out.String(),
			errout.String())
	}
	for _, raw := range push.objects {
		var o stix.Object
		if err := json.Unmarshal(raw, &o); err != nil || o.ID == "" || o.Type == "bundle" {
			t.Errorf("an object sent: %s (%v)", raw, err)
		}
	}

	for name, err := range map[string]error{
		"a mark that is not one": exportSTIX(ctx, g, catalog, root, exportRequest{tlp: "purple"}, d),
		"a part that is not one": exportSTIX(ctx, g, catalog, root, exportRequest{include: "people"}, d),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
}

// A request for a bundle is refused when it asks for what a bundle is
// not, and a TAXII server takes nothing but a bundle.
func TestExportSTIXRequest(t *testing.T) {
	stixTo := func(to, format string) error {
		return exportRequest{operation: "export-stix"}.check(delivery{to: to, format: format})
	}
	for name, err := range map[string]error{
		"a bundle to a SIEM":           stixTo("splunk", export.FormatJSONL),
		"a bundle as CSV":              stixTo("", export.FormatCSV),
		"a bundle with a mark unknown": exportRequest{operation: "export-stix", tlp: "purple"}.check(delivery{format: "json"}),
		"findings to a TAXII server": exportRequest{operation: "export-findings"}.check(delivery{to: taxii.Name,
			format: export.FormatJSONL}),
		"findings with a mark": exportRequest{operation: "export-findings", tlp: "red"}.check(delivery{
			format: export.FormatJSONL}),
		"an inventory of one part": exportRequest{operation: "export-inventory", include: "assets"}.check(delivery{
			format: export.FormatJSONL}),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
	for name, err := range map[string]error{
		"a bundle":                  stixTo("", export.FormatJSONL),
		"a bundle as JSON":          stixTo("", "json"),
		"a bundle to TAXII":         stixTo(taxii.Name, export.FormatJSONL),
		"a bundle to TAXII, marked": exportRequest{operation: "export-stix", tlp: "green"}.check(delivery{to: "TAXII", format: "json"}),
	} {
		if err != nil {
			t.Errorf("%s was refused: %v", name, err)
		}
	}
}

// The TAXII server is read from the configuration and its credentials
// from the store or the environment, never from a flag.
func TestSTIXPusher(t *testing.T) {
	cfg := config.NewConfig()
	none := func(string) (string, bool) { return "", false }
	if _, err := stixPusher(cfg, nil, none, nil); err == nil ||
		!strings.Contains(err.Error(), "options.export.taxii lacks url and collection") {
		t.Errorf("no settings: %v", err)
	}
	cfg.Options[config.ExportOption] = map[string]interface{}{
		"taxii": map[string]interface{}{"url": "https://taxii.acme.example/taxii2/root/", "collection": "c1"},
	}
	if _, err := stixPusher(cfg, nil, none, nil); err == nil ||
		!strings.Contains(err.Error(), "amass secrets set -set export TAXII apikey") {
		t.Errorf("no credentials: %v", err)
	}
	if _, err := stixPusher(cfg, nil, none, []string{"AMASS_SECRET_TAXII_APIKEY=t"}); err != nil {
		t.Errorf("a token in the environment: %v", err)
	}
	if _, err := stixPusher(cfg, nil, none, []string{"AMASS_SECRET_TAXII_USERNAME=u",
		"AMASS_SECRET_TAXII_PASSWORD=p"}); err != nil {
		t.Errorf("a user name and a password in the environment: %v", err)
	}
	cfg.Options[config.ExportOption] = map[string]interface{}{
		"taxii": map[string]interface{}{"url": "https://taxii.acme.example/taxii2/root/", "collection": "c1",
			"index": "x"},
	}
	if _, err := stixPusher(cfg, nil, none, []string{"AMASS_SECRET_TAXII_APIKEY=t"}); err == nil ||
		!strings.Contains(err.Error(), "options.export.taxii accepts") {
		t.Errorf("a setting TAXII does not have: %v", err)
	}
}
