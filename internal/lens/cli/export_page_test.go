// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// Every file of the Exports page is made with every choice it offers, and
// each is an export's or the report's.
func TestExportFilesAreMade(t *testing.T) {
	g := graphtest.ServicesFixture()
	root, err := groupRoot(context.Background(), g, "owasp.org", "")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.NewConfig()
	for _, f := range ExportFiles() {
		if _, ok := exportOps[f.Name]; !ok && f.Name != surfaceReport {
			t.Errorf("%s is not an export", f.Name)
		}
		tries := []map[string]string{nil}
		for _, o := range f.Options {
			for _, c := range o.Choices {
				tries = append(tries, map[string]string{o.Name: c[0]})
			}
		}
		for _, chosen := range tries {
			var out, notes bytes.Buffer
			made, err := WriteExportFile(context.Background(), g, cfg, root, f.Name, chosen, &out, &notes)
			if err != nil {
				t.Errorf("%s %v: %v", f.Name, chosen, err)
				continue
			}
			if strings.Contains(made.File, "{") || made.Type == "" {
				t.Errorf("%s %v is saved as %q, %q", f.Name, chosen, made.File, made.Type)
			}
			if made.Type == "application/json" && !json.Valid(out.Bytes()) {
				t.Errorf("%s %v is not JSON", f.Name, chosen)
			}
		}
	}
	for name, chosen := range map[string]map[string]string{"findings": {"format": "exe"}, "nothing": nil} {
		if _, err := WriteExportFile(context.Background(), g, cfg, root, name, chosen, &bytes.Buffer{},
			&bytes.Buffer{}); err == nil {
			t.Errorf("%s %v was made", name, chosen)
		}
	}
}

func TestDeliveriesOfThePage(t *testing.T) {
	cfg := config.NewConfig()
	if steps, err := Deliveries(cfg); err != nil || len(steps) != 0 {
		t.Errorf("deliveries = %v, %v", steps, err)
	}
	cfg.Options = map[string]any{"export": map[string]any{"run": map[string]any{"alerts": []any{"slack"},
		"findings": "splunk"}}}
	steps, err := Deliveries(cfg)
	if err != nil || strings.Join(steps, "; ") != "findings to splunk; alerts to slack" {
		t.Errorf("deliveries = %v, %v", steps, err)
	}

	// a preview sends nothing, and names what is not set up
	g := graphtest.ServicesFixture()
	root, err := groupRoot(context.Background(), g, "owasp.org", "")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Options["output_directory"] = t.TempDir()
	var out bytes.Buffer
	err = Deliver(context.Background(), g, cfg, nil, nil, root, false, &out)
	if err == nil || !strings.Contains(out.String(), "previewed") ||
		!strings.Contains(out.String(), "findings to splunk") || !strings.Contains(out.String(), "Failed") {
		t.Errorf("preview = %v\n%s", err, out.String())
	}
}
