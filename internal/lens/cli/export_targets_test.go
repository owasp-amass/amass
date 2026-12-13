// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/engagement"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// scopeFile writes a scope file and returns its path.
func scopeFile(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scope.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// amass export targets writes a domain's names a line each, or what
// -include asks for; what it holds and what it left out go to the error
// stream. With a scope it writes only what the scope allows.
func TestExportTargets(t *testing.T) {
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	root := g.Assets["owasp.org"]
	run := func(req exportRequest, since time.Time, path string) (string, string) {
		t.Helper()
		var out, errout bytes.Buffer
		d := delivery{format: export.FormatJSONL, path: path, out: &out, errout: &errout}
		if err := exportTargets(context.Background(), g, catalog, root, req, since, d); err != nil {
			t.Fatal(err)
		}
		return out.String(), errout.String()
	}
	lines := func(text string) map[string]bool {
		set := map[string]bool{}
		for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
			set[line] = true
		}
		return set
	}

	out, said := run(exportRequest{}, time.Time{}, "")
	names := lines(out)
	if !names["owasp.org"] || !names["www.owasp.org"] || !names["portal.owasp.org"] ||
		strings.ContainsAny(out, ":/ ") || !strings.Contains(said, "Targets for owasp.org: names ") ||
		strings.Contains(said, "Left out") {
		t.Errorf("names: %q, said %q", out, said)
	}

	// the address a name points at that the subject does not hold is
	// listed unless only its own are asked for
	out, _ = run(exportRequest{include: "addresses"}, time.Time{}, "")
	if all := lines(out); len(all) != 2 || !all["203.0.113.11"] {
		t.Errorf("addresses: %q", out)
	}
	out, said = run(exportRequest{include: "addresses", own: true}, time.Time{}, "")
	if out != "203.0.113.11\n" || !strings.Contains(said, "Left out: 1 not the subject's own") {
		t.Errorf("its own addresses: %q, said %q", out, said)
	}

	out, said = run(exportRequest{include: "networks,services"}, time.Time{}, "")
	held := lines(out)
	if !held["203.0.113.0/24"] || !held["www.owasp.org:443"] || !held["owasp.org:443"] ||
		!held["portal.owasp.org:2222"] || !strings.Contains(said, "Targets for owasp.org: networks ") ||
		!strings.Contains(said, ", services ") {
		t.Errorf("networks and services: %q, said %q", out, said)
	}
	// a service not seen in the time asked for is left out, and counted
	out, said = run(exportRequest{include: "services"}, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), "")
	if out != "" || !strings.Contains(said, "services 0") || !strings.Contains(said, " not seen since 2026-12-01") {
		t.Errorf("services not seen: %q, said %q", out, said)
	}

	// a scope: every name under the domain but one, and the addresses of
	// the subject's own autonomous system
	scope, err := engagement.Parse([]byte("name: Q1 external test\nin:\n  - \"*.owasp.org\"\n  - AS64500\n"+
		"out:\n  - portal.owasp.org\n"), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	out, said = run(exportRequest{scope: scope}, time.Time{}, "")
	names = lines(out)
	if !names["www.owasp.org"] || names["portal.owasp.org"] || names["owasp.org"] ||
		!strings.Contains(said, "Held to the scope of Q1 external test") || !strings.Contains(said, " out of scope") ||
		!strings.Contains(said, " not in the scope file") {
		t.Errorf("names in scope: %q, said %q", out, said)
	}
	out, said = run(exportRequest{scope: scope, include: "addresses"}, time.Time{}, "")
	if out != "203.0.113.11\n" || !strings.Contains(said, "Left out: 1 not in the scope file") {
		t.Errorf("addresses in scope: %q, said %q", out, said)
	}

	// to a file only its owner can read, and nothing to standard output
	path := filepath.Join(t.TempDir(), "names.txt")
	out, _ = run(exportRequest{}, time.Time{}, path)
	written, err := os.ReadFile(path)
	if err != nil || out != "" || !lines(string(written))["www.owasp.org"] {
		t.Errorf("a file: %q, %v; standard output %q", written, err, out)
	}
	if info, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Errorf("the file's mode: %v, %v", info, err)
	}

	var sink bytes.Buffer
	d := delivery{format: export.FormatJSONL, out: &sink, errout: &sink}
	if err := exportTargets(context.Background(), g, catalog, root, exportRequest{include: "people"}, time.Time{},
		d); err == nil || !strings.Contains(err.Error(), "a target list holds") {
		t.Errorf("a list of people: %v", err)
	}
}

// A target list is plain lines to a file or to standard output; -scope
// and -own are its alone, and -include its and a STIX bundle's.
func TestExportTargetsRequest(t *testing.T) {
	list := func(req exportRequest, d delivery) error {
		req.operation = "export-targets"
		if d.format == "" {
			d.format = export.FormatJSONL
		}
		return req.check(d)
	}
	other := func(operation string, req exportRequest) error {
		req.operation = operation
		return req.check(delivery{format: export.FormatJSONL})
	}
	for name, err := range map[string]error{
		"targets sent to a SIEM":      list(exportRequest{}, delivery{to: "splunk"}),
		"targets sent to Jira":        list(exportRequest{}, delivery{to: "jira"}),
		"targets as CSV":              list(exportRequest{}, delivery{format: export.FormatCSV}),
		"targets of people":           list(exportRequest{include: "names,people"}, delivery{}),
		"targets applied":             list(exportRequest{apply: true}, delivery{}),
		"targets with a sharing mark": list(exportRequest{tlp: "amber"}, delivery{}),
		"findings held to a scope":    other("export-findings", exportRequest{scopePath: "scope.yaml"}),
		"an inventory of its own":     other("export-inventory", exportRequest{own: true}),
		"an inventory of names":       other("export-inventory", exportRequest{include: "names"}),
		"findings with a mark":        other("export-findings", exportRequest{tlp: "amber"}),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
	for name, err := range map[string]error{
		"targets":                    list(exportRequest{}, delivery{}),
		"targets to a file":          list(exportRequest{include: "names, services", own: true}, delivery{path: "x"}),
		"targets held to a scope":    list(exportRequest{scopePath: "scope.yaml", since: "7d"}, delivery{}),
		"a bundle of the assets":     other("export-stix", exportRequest{include: "assets", tlp: "green"}),
		"an inventory, as it was":    other("export-inventory", exportRequest{}),
		"the findings, as they were": other("export-findings", exportRequest{}),
	} {
		if err != nil {
			t.Errorf("%s was refused: %v", name, err)
		}
	}
}

// The scope is the file -scope names, or else the one the configuration
// names; an export that aims no tool reads neither, and an engagement
// outside its dates is refused before anything is read.
func TestReadScope(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	named := scopeFile(t, "name: Q1 external test\nfrom: 2026-12-01\nuntil: 2026-12-19\nin:\n  - \"*.owasp.org\"\n")
	configured := scopeFile(t, "name: Standing scope\nout:\n  - portal.owasp.org\n")
	cfg := config.NewConfig()

	req := exportRequest{operation: "export-targets"}
	if err := req.readScope(cfg, now); err != nil || req.scope != nil {
		t.Errorf("no scope: %+v, %v", req.scope, err)
	}
	req = exportRequest{operation: "export-targets", scopePath: named}
	if err := req.readScope(cfg, now); err != nil || req.scope == nil || req.scope.Name != "Q1 external test" {
		t.Errorf("the scope -scope names: %+v, %v", req.scope, err)
	}
	for _, when := range []time.Time{now.AddDate(0, -1, 0), now.AddDate(0, 1, 0)} {
		req = exportRequest{operation: "export-targets", scopePath: named}
		if err := req.readScope(cfg, when); err == nil || !strings.Contains(err.Error(), "the engagement Q1 external test") {
			t.Errorf("at %s: %v", when, err)
		}
	}
	req = exportRequest{operation: "export-targets", scopePath: filepath.Join(t.TempDir(), "none.yaml")}
	if err := req.readScope(cfg, now); err == nil || !strings.Contains(err.Error(), "the scope file") {
		t.Errorf("a scope file that is not there: %v", err)
	}

	cfg.Options[config.ExportOption] = map[string]interface{}{"scope": configured}
	req = exportRequest{operation: "export-targets"}
	if err := req.readScope(cfg, now); err != nil || req.scope == nil || req.scope.Name != "Standing scope" ||
		req.scopePath != configured {
		t.Errorf("the scope the configuration names: %+v, %v", req.scope, err)
	}
	req = exportRequest{operation: "export-targets", scopePath: named}
	if err := req.readScope(cfg, now); err != nil || req.scope.Name != "Q1 external test" {
		t.Errorf("-scope over the configuration: %+v, %v", req.scope, err)
	}

	// through the request: a target list reads the scope, another export
	// does not
	none := func(string) (string, bool) { return "", false }
	req, d := exportRequest{operation: "export-targets"}, delivery{format: export.FormatJSONL}
	if err := connectExport(&req, &d, cfg, nil, none, nil); err != nil || req.scope == nil {
		t.Errorf("a target list: %+v, %v", req.scope, err)
	}
	req = exportRequest{operation: "export-findings"}
	if err := connectExport(&req, &d, cfg, nil, none, nil); err != nil || req.scope != nil {
		t.Errorf("findings read a scope: %+v, %v", req.scope, err)
	}
}
