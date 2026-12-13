// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/engagement"
	"github.com/owasp-amass/amass/v5/internal/export/sysreptor"
	"github.com/owasp-amass/amass/v5/internal/export/ticket"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// fakeProject stands in for a SysReptor project.
type fakeProject struct {
	held    map[string]sysreptor.Held
	created []sysreptor.Finding
	fail    error
}

func (p *fakeProject) Label() string { return "SysReptor project test" }

func (p *fakeProject) Held(context.Context) (map[string]sysreptor.Held, error) {
	out := map[string]sysreptor.Held{}
	for key, h := range p.held {
		out[key] = h
	}
	return out, nil
}

func (p *fakeProject) Create(_ context.Context, f sysreptor.Finding) (string, error) {
	if p.fail != nil {
		return "", p.fail
	}
	if p.held == nil {
		p.held = map[string]sysreptor.Held{}
	}
	p.created = append(p.created, f)
	id := fmt.Sprintf("finding-%d", len(p.held)+1)
	p.held[f.Key] = sysreptor.Held{ID: id, Title: f.Data.Title, Components: f.Data.AffectedComponents}
	return id, nil
}

// reportFindings are three findings of a made-up subject, as SysReptor
// takes them.
func reportFindings(t *testing.T) []sysreptor.Finding {
	t.Helper()
	tickets, _, err := ticket.Tickets("FQDN", "acme.example", []export.Finding{
		{Lens: "exposure", Kind: "remote_access", Title: "Remote access open to the Internet", Severity: "high",
			Asset: "vpn.acme.example", AssetType: "FQDN"},
		{Lens: "mail", Kind: "no_dmarc", Title: "No DMARC policy", Severity: "medium", Asset: "acme.example",
			AssetType: "FQDN"},
		{Lens: "people", Kind: "named_staff", Title: "Staff named in public records", Severity: "info", Count: 9},
	}, export.SeverityInfo)
	if err != nil || len(tickets) != 3 {
		t.Fatalf("%d tickets, %v", len(tickets), err)
	}
	return sysreptor.Build(tickets)
}

// Findings are added to a project only with -apply, each once: one the
// project holds is left as it is, and when what it lists as affected is
// no longer what Amass reports, that is said and nothing is changed.
func TestAddFindings(t *testing.T) {
	findings := reportFindings(t)
	project := &fakeProject{}
	run := func(apply bool) string {
		t.Helper()
		var out bytes.Buffer
		if err := addFindings(context.Background(), project, findings, apply, delivery{out: &out, errout: &out}); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	said := run(false)
	if len(project.created) != 0 || strings.Count(said, "Would add: ") != 3 ||
		!strings.Contains(said, "SysReptor project test: 3 to add, 0 already there and left as they are") ||
		!strings.Contains(said, "Nothing was changed: add -apply") {
		t.Errorf("a preview: %d created, said %q", len(project.created), said)
	}
	said = run(true)
	if len(project.created) != 3 || strings.Count(said, "Added: ") != 3 || strings.Contains(said, "Nothing was changed") ||
		!strings.Contains(said, "Added: Remote access open to the Internet (high)") ||
		!strings.Contains(said, "3 added, 0 already there") {
		t.Errorf("with -apply: %d created, said %q", len(project.created), said)
	}
	said = run(true)
	if len(project.created) != 3 || !strings.Contains(said, "0 added, 3 already there") || strings.Contains(said, "has changed") {
		t.Errorf("again: %d created, said %q", len(project.created), said)
	}

	// a tester rewrote one and kept its key; Amass now reports another
	// asset for it
	key := findings[0].Key
	project.held[key] = sysreptor.Held{ID: "finding-1", Title: "Remote access, as the tester put it",
		Components: []string{"vpn.acme.example", "rdp.acme.example"}}
	said = run(true)
	if len(project.created) != 3 || !strings.Contains(said, "what Amass reports as affected has changed: Remote "+
		"access, as the tester put it") || !strings.Contains(said, "1 of those there list other affected components") ||
		project.held[key].Title != "Remote access, as the tester put it" {
		t.Errorf("a finding a tester changed: %d created, said %q", len(project.created), said)
	}
	// the same components in another order are the same
	if !sameComponents([]string{"b", "a"}, []string{"a", "b"}) || sameComponents([]string{"a"}, []string{"a", "a"}) ||
		sameComponents([]string{"a", "b"}, []string{"a", "c"}) || !sameComponents(nil, []string{}) {
		t.Error("what is affected is not compared as it should be")
	}

	failing := &fakeProject{fail: errors.New("sysreptor.example answered 403 Forbidden")}
	var out bytes.Buffer
	err := addFindings(context.Background(), failing, findings, true, delivery{out: &out, errout: &out})
	if err == nil || !strings.Contains(err.Error(), "403 Forbidden") || !strings.Contains(err.Error(), "0 findings were added") {
		t.Errorf("a project that refuses: %v", err)
	}
	if !knownReport(sysreptor.Name) || knownReport("splunk") || strings.Join(reportNames(), ",") != "faraday,"+sysreptor.Name {
		t.Errorf("the report tools: %v", reportNames())
	}
}

// amass export sysreptor writes a domain's findings as the list reptor
// reads, one for each kind of finding, without naming a person; with
// -min-severity only the more severe, with a scope only what it allows,
// and with a project it adds what the project lacks.
func TestExportSysReptor(t *testing.T) {
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	root := g.Assets["owasp.org"]
	type finding struct {
		Status string `json:"status"`
		Data   struct {
			Title       string   `json:"title"`
			Severity    string   `json:"severity"`
			Description string   `json:"description"`
			Affected    []string `json:"affected_components"`
		} `json:"data"`
	}
	run := func(req exportRequest) ([]finding, string, string) {
		t.Helper()
		req.operation = "export-sysreptor"
		var out, errout bytes.Buffer
		d := delivery{format: export.FormatJSONL, out: &out, errout: &errout}
		if req.project != nil {
			d.to = sysreptor.Name
		}
		if err := exportSysReptor(context.Background(), g, catalog, root, req, d); err != nil {
			t.Fatal(err)
		}
		var list []finding
		if req.project == nil {
			if err := json.Unmarshal(out.Bytes(), &list); err != nil {
				t.Fatalf("%v:\n%s", err, out.String())
			}
		}
		return list, out.String(), errout.String()
	}
	all, text, said := run(exportRequest{})
	if len(all) == 0 || !strings.Contains(said, "SysReptor findings for owasp.org: ") || strings.Contains(said, "Left out") ||
		strings.Contains(text, "Shared Person") || strings.Contains(text, "cvss") {
		t.Fatalf("%d findings, said %q", len(all), said)
	}
	titles := map[string]bool{}
	for _, f := range all {
		if f.Status != "in-progress" || f.Data.Title == "" || titles[f.Data.Title] || len(f.Data.Affected) == 0 ||
			!strings.Contains(f.Data.Description, "Amass key: "+ticket.KeyPrefix) {
			t.Errorf("the finding %+v", f)
		}
		titles[f.Data.Title] = true
	}
	high, _, _ := run(exportRequest{minSeverity: "high"})
	if len(high) > len(all) {
		t.Errorf("%d findings at high, of %d", len(high), len(all))
	}
	for _, f := range high {
		if f.Data.Severity != "high" {
			t.Errorf("a finding at high that is %s: %s", f.Data.Severity, f.Data.Title)
		}
	}
	scope, err := engagement.Parse([]byte("name: Q1 external test\nin:\n  - utica.edu\n"), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	held, _, said := run(exportRequest{scope: scope})
	if len(held) > len(all) || !strings.Contains(said, "Held to the scope of Q1 external test") {
		t.Errorf("%d findings in scope of %d, said %q", len(held), len(all), said)
	}

	project := &fakeProject{}
	_, did, said := run(exportRequest{project: project})
	if len(project.created) != 0 || strings.Count(did, "Would add: ") != len(all) ||
		!strings.Contains(said, "SysReptor findings for owasp.org: ") {
		t.Errorf("a preview: %d created, did %q", len(project.created), did)
	}
	_, did, _ = run(exportRequest{project: project, apply: true})
	if len(project.created) != len(all) || !strings.Contains(did, fmt.Sprintf("%d added, 0 already there", len(all))) {
		t.Errorf("with -apply: %d created of %d, did %q", len(project.created), len(all), did)
	}
	_, did, _ = run(exportRequest{project: project, apply: true})
	if len(project.created) != len(all) || !strings.Contains(did, fmt.Sprintf("0 added, %d already there", len(all))) {
		t.Errorf("again: %d created of %d, did %q", len(project.created), len(all), did)
	}
}

// The findings for SysReptor go to a file, to standard output or into a
// SysReptor project, and nowhere else; they are held to a scope, take a
// least severity, and are not narrowed by kind.
func TestExportSysReptorRequest(t *testing.T) {
	check := func(operation string, req exportRequest, d delivery) error {
		req.operation = operation
		if d.format == "" {
			d.format = export.FormatJSONL
		}
		return req.check(d)
	}
	for name, err := range map[string]error{
		"sent to a SIEM":             check("export-sysreptor", exportRequest{}, delivery{to: "splunk"}),
		"other records into it":      check("export-findings", exportRequest{}, delivery{to: "sysreptor"}),
		"a target list into it":      check("export-targets", exportRequest{}, delivery{to: "sysreptor"}),
		"written and added":          check("export-sysreptor", exportRequest{}, delivery{to: "sysreptor", path: "f.json"}),
		"applied to a file":          check("export-sysreptor", exportRequest{apply: true}, delivery{path: "f.json"}),
		"applied to nothing":         check("export-sysreptor", exportRequest{apply: true}, delivery{}),
		"narrowed by kind":           check("export-sysreptor", exportRequest{include: "names"}, delivery{}),
		"its own addresses":          check("export-sysreptor", exportRequest{own: true}, delivery{}),
		"a severity that is not":     check("export-sysreptor", exportRequest{minSeverity: "urgent"}, delivery{}),
		"as CSV":                     check("export-sysreptor", exportRequest{}, delivery{format: export.FormatCSV}),
		"targets by severity":        check("export-targets", exportRequest{minSeverity: "high"}, delivery{}),
		"a marked file":              check("export-sysreptor", exportRequest{tlp: "amber"}, delivery{}),
		"a graph applied, as it was": check("export-bloodhound", exportRequest{apply: true}, delivery{}),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
	for name, err := range map[string]error{
		"to standard output":    check("export-sysreptor", exportRequest{}, delivery{}),
		"to a file, in a scope": check("export-sysreptor", exportRequest{minSeverity: "medium", scopePath: "scope.yaml"}, delivery{path: "f.json"}),
		"a preview":             check("export-sysreptor", exportRequest{}, delivery{to: "sysreptor"}),
		"added":                 check("export-sysreptor", exportRequest{apply: true, minSeverity: "low"}, delivery{to: "SysReptor"}),
		"targets, as they were": check("export-targets", exportRequest{include: "addresses", own: true}, delivery{}),
	} {
		if err != nil {
			t.Errorf("%s was refused: %v", name, err)
		}
	}
}
