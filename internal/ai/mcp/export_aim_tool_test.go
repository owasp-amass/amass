// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/owasp-amass/amass/v5/internal/ai"
	"github.com/owasp-amass/amass/v5/internal/aim"
	"github.com/owasp-amass/amass/v5/internal/export/engagement"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// aimParts calls one of the tools that aim other tools and gives the
// parts of its answer: the summary, then the file when one is given.
func aimParts(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) ([]string, bool) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var parts []string
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			parts = append(parts, tc.Text)
		}
	}
	return parts, res.IsError
}

// aimSummary is the first part of an answer.
type aimSummary struct {
	Subject  string   `json:"subject"`
	Holds    string   `json:"holds"`
	FileName string   `json:"file_name"`
	Bytes    int      `json:"bytes"`
	Scope    string   `json:"scope"`
	Note     string   `json:"note"`
	LeftOut  []string `json:"left_out"`
	TooLarge string   `json:"too_large"`
}

// aimSession serves the fixture's tools held to the scope given, and
// connects to them as a read-only client.
func aimSession(t *testing.T, scope ScopeReader) *mcp.ClientSession {
	t.Helper()
	runner := ai.ToolRunner{Graph: namedGraph{graphtest.ServicesFixture()}, Limits: graph.DefaultLimits(),
		Catalog: graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}}
	h := NewHTTPServer(runner, readerToken)
	h.Scope = scope
	server := httptest.NewServer(h.Handler())
	t.Cleanup(server.Close)
	return connect(t, server.URL, readerToken, nil)
}

// The tools that aim other tools give a summary and then the file the
// command writes: the targets as a list, an Nmap file, a Burp scope or a
// ZAP context, the findings as a Navigator layer, and a BloodHound
// graph. With no scope configured each says that nothing limits it.
func TestExportAimTools(t *testing.T) {
	cs := aimSession(t, nil)
	ask := func(tool string, args map[string]any) (aimSummary, string) {
		t.Helper()
		parts, isErr := aimParts(t, cs, tool, args)
		if isErr || len(parts) != 2 {
			t.Fatalf("%s %v: %d parts, an error %v: %v", tool, args, len(parts), isErr, parts)
		}
		var s aimSummary
		if err := json.Unmarshal([]byte(parts[0]), &s); err != nil {
			t.Fatalf("%v: %s", err, parts[0])
		}
		if s.Subject != "owasp.org" || s.Bytes != len(parts[1]) || s.TooLarge != "" ||
			!strings.Contains(s.Scope, "No engagement scope is configured") ||
			!strings.Contains(s.Note, "Nothing was sent") {
			t.Errorf("%s %v: the summary %s", tool, args, parts[0])
		}
		return s, parts[1]
	}

	s, file := ask(ToolExportTargets, map[string]any{"subject": "owasp.org"})
	if !strings.HasPrefix(s.Holds, "Targets for owasp.org: names ") || s.FileName != "targets.txt" ||
		!strings.Contains("\n"+file, "\nwww.owasp.org\n") || !strings.Contains("\n"+file, "\nportal.owasp.org\n") {
		t.Errorf("the list: %+v\n%s", s, file)
	}
	_, file = ask(ToolExportTargets, map[string]any{"subject": "owasp.org", "include": "addresses", "held_only": true})
	if !strings.Contains("\n"+file, "\n203.0.113.11\n") || strings.Contains(file, "owasp.org") {
		t.Errorf("its own addresses: %s", file)
	}
	s, file = ask(ToolExportTargets, map[string]any{"subject": "owasp.org", "format": "nmap", "any_age": true})
	if !strings.HasPrefix(s.Holds, "Nmap XML for owasp.org: hosts ") || s.FileName != "amass-nmap.xml" ||
		!strings.Contains(file, "<!DOCTYPE nmaprun>") || !strings.Contains(file, `args="amass export nmap -d owasp.org"`) {
		t.Errorf("the Nmap file: %+v\n%s", s, file)
	}
	s, file = ask(ToolExportTargets, map[string]any{"subject": "owasp.org", "format": "burp"})
	var burp struct {
		Target struct {
			Scope struct {
				Include []map[string]any `json:"include"`
			} `json:"scope"`
		} `json:"target"`
	}
	if err := json.Unmarshal([]byte(file), &burp); err != nil || len(burp.Target.Scope.Include) == 0 ||
		!strings.HasPrefix(s.Holds, "Burp scope for owasp.org: ") {
		t.Errorf("the Burp scope: %v, %+v\n%s", err, s, file)
	}
	s, file = ask(ToolExportTargets, map[string]any{"subject": "owasp.org", "format": "zap"})
	if !strings.HasPrefix(s.Holds, "ZAP context for owasp.org: ") || !strings.Contains(file, "<context>") {
		t.Errorf("the ZAP context: %+v\n%s", s, file)
	}

	s, file = ask(ToolExportNavigator, map[string]any{"subject": "owasp.org"})
	var layer struct {
		Versions struct {
			Layer string `json:"layer"`
		} `json:"versions"`
	}
	if err := json.Unmarshal([]byte(file), &layer); err != nil || layer.Versions.Layer != "4.5" ||
		!strings.HasPrefix(s.Holds, "ATT&CK Navigator layer for owasp.org: ") || s.FileName != "navigator-layer.json" {
		t.Errorf("the layer: %v, %+v\n%s", err, s, file)
	}

	type payload struct {
		Metadata map[string]string `json:"metadata"`
		Graph    struct {
			Nodes []struct {
				Kinds []string `json:"kinds"`
			} `json:"nodes"`
		} `json:"graph"`
	}
	findings := func(file string) (int, payload) {
		t.Helper()
		var p payload
		if err := json.Unmarshal([]byte(file), &p); err != nil {
			t.Fatalf("%v: %s", err, file)
		}
		n := 0
		for _, node := range p.Graph.Nodes {
			if len(node.Kinds) > 0 && node.Kinds[0] == "Amass_Finding" {
				n++
			}
		}
		return n, p
	}
	s, file = ask(ToolExportBloodHound, map[string]any{"subject": "owasp.org"})
	found, all := findings(file)
	if all.Metadata["source_kind"] != "Amass" || found == 0 || s.FileName != "bloodhound-graph.json" ||
		!strings.HasPrefix(s.Holds, "BloodHound graph for owasp.org: nodes ") {
		t.Errorf("the graph: %d findings, %+v", found, s)
	}
	_, file = ask(ToolExportBloodHound, map[string]any{"subject": "owasp.org", "include": "assets"})
	if found, assets := findings(file); found != 0 || len(assets.Graph.Nodes) == 0 ||
		len(assets.Graph.Nodes) >= len(all.Graph.Nodes) {
		t.Errorf("the assets alone: %d findings among %d nodes of %d", found, len(assets.Graph.Nodes),
			len(all.Graph.Nodes))
	}

	s, file = ask(ToolExportReport, map[string]any{"subject": "owasp.org", "tool": "sysreptor"})
	type reported struct {
		Status string `json:"status"`
		Data   struct {
			Title    string `json:"title"`
			Severity string `json:"severity"`
		} `json:"data"`
	}
	var report, severe []reported
	if err := json.Unmarshal([]byte(file), &report); err != nil || len(report) == 0 || report[0].Status != "in-progress" ||
		report[0].Data.Title == "" || s.FileName != "sysreptor-findings.json" ||
		!strings.HasPrefix(s.Holds, "SysReptor findings for owasp.org: ") || strings.Contains(file, "cvss") {
		t.Errorf("the findings for SysReptor: %v, %+v\n%s", err, s, file)
	}
	_, file = ask(ToolExportReport, map[string]any{"subject": "owasp.org", "tool": "sysreptor", "min_severity": "high"})
	if err := json.Unmarshal([]byte(file), &severe); err != nil || len(severe) > len(report) {
		t.Errorf("the severe findings: %v, %d of %d", err, len(severe), len(report))
	}
	for _, f := range severe {
		if f.Data.Severity != "high" {
			t.Errorf("a finding at high that is %s: %s", f.Data.Severity, f.Data.Title)
		}
	}
	s, file = ask(ToolExportReport, map[string]any{"subject": "owasp.org", "tool": "faraday"})
	if rows, err := csv.NewReader(strings.NewReader(file)).ReadAll(); err != nil || len(rows) < 2 || rows[0][0] != "target" ||
		s.FileName != "faraday.csv" || !strings.HasPrefix(s.Holds, "Faraday CSV for owasp.org: hosts ") {
		t.Errorf("the findings for Faraday: %v, %+v\n%s", err, s, file)
	}
	// the summary alone counts the findings by severity and kind, with no file
	parts, isErr := aimParts(t, cs, ToolExportReport, map[string]any{"subject": "owasp.org", "tool": "sysreptor",
		"summary_only": true})
	var brief struct {
		Note   string         `json:"note"`
		ByKind map[string]int `json:"by_kind"`
	}
	if isErr || len(parts) != 1 || json.Unmarshal([]byte(parts[0]), &brief) != nil || len(brief.ByKind) == 0 ||
		!strings.Contains(brief.Note, "without summary_only") {
		t.Errorf("the summary alone: %v", parts)
	}
	if res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: ToolExportTargets,
		Arguments: map[string]any{"subject": "owasp.org", "summary_only": true}}); err == nil && !res.IsError {
		t.Error("a list was given as a summary alone")
	}
	s, file = ask(ToolExportWordlist, map[string]any{"subject": "owasp.org"})
	if !strings.Contains("\n"+file, "\nwww\n") || strings.Contains(file, "owasp.org") || s.FileName != "wordlist.txt" ||
		!strings.HasPrefix(s.Holds, "Wordlist for owasp.org: labels ") {
		t.Errorf("the wordlist: %+v\n%s", s, file)
	}
	// a report tool must be named, by the schema or by the tool
	if res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: ToolExportReport,
		Arguments: map[string]any{"subject": "owasp.org"}}); err == nil && !res.IsError {
		t.Error("findings for no report tool were given")
	}

	for name, args := range map[string]map[string]any{
		"a subject that is not held": {"subject": "missing.example"},
		"a kind that is not one":     {"subject": "owasp.org", "include": "people"},
		"an Nmap file of names":      {"subject": "owasp.org", "format": "nmap", "include": "names"},
		"a Burp scope of services":   {"subject": "owasp.org", "format": "burp", "include": "services"},
		"days and any age":           {"subject": "owasp.org", "since_days": 7, "any_age": true},
	} {
		if parts, isErr := aimParts(t, cs, ToolExportTargets, args); !isErr {
			t.Errorf("%s was not refused: %v", name, parts)
		}
	}
}

// With a scope configured the tools are held to it and say so, and an
// assistant has no way to name another: a scope that cannot be read, or
// an engagement that is over, refuses every answer.
func TestExportAimToolsScope(t *testing.T) {
	scope, err := engagement.Parse([]byte("name: Q1 external test\nout:\n  - portal.owasp.org\n"), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	cs := aimSession(t, func(time.Time) (*engagement.Scope, error) { return scope, nil })
	parts, isErr := aimParts(t, cs, ToolExportTargets, map[string]any{"subject": "owasp.org"})
	if isErr || len(parts) != 2 {
		t.Fatalf("the list in scope: %v", parts)
	}
	var s aimSummary
	if err := json.Unmarshal([]byte(parts[0]), &s); err != nil {
		t.Fatal(err)
	}
	if s.Scope != "Held to the scope of Q1 external test" || len(s.LeftOut) == 0 ||
		strings.Contains(parts[1], "portal.owasp.org") || !strings.Contains("\n"+parts[1], "\nwww.owasp.org\n") {
		t.Errorf("the list in scope: %s\n%s", parts[0], parts[1])
	}
	asked := map[string]map[string]any{
		ToolExportTargets:    {"subject": "owasp.org"},
		ToolExportNavigator:  {"subject": "owasp.org"},
		ToolExportBloodHound: {"subject": "owasp.org"},
		ToolExportReport:     {"subject": "owasp.org", "tool": "sysreptor"},
		ToolExportWordlist:   {"subject": "owasp.org", "include": "labels,paths"},
	}
	for tool, args := range asked {
		parts, isErr := aimParts(t, cs, tool, args)
		if isErr || len(parts) != 2 || !strings.Contains(parts[0], "Held to the scope of Q1 external test") {
			t.Errorf("%s in scope: %v", tool, parts)
		}
	}
	// the tools take no scope: one named anyway is refused, by the
	// schema or by the tool, and never read
	for tool, args := range asked {
		named := map[string]any{"scope": "other.yaml"}
		for k, v := range args {
			named[k] = v
		}
		res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: named})
		if err == nil && !res.IsError {
			t.Errorf("%s took a scope an assistant named", tool)
		}
	}

	over := aimSession(t, func(time.Time) (*engagement.Scope, error) {
		return nil, errors.New("the engagement Q1 external test ended")
	})
	for tool, args := range asked {
		parts, isErr := aimParts(t, over, tool, args)
		if !isErr || len(parts) != 1 || !strings.Contains(parts[0], "ended") {
			t.Errorf("%s past the engagement: %v", tool, parts)
		}
	}
}

// The scope is the one the configuration file names, read again for
// every answer; no file is no scope, and a scope that cannot be known
// is an error, never no scope.
func TestConfiguredScope(t *testing.T) {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	if s, err := ConfiguredScope("")(now); s != nil || err != nil {
		t.Errorf("no configuration file: %v, %v", s, err)
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "config.yaml")
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := ConfiguredScope(file)
	if _, err := read(now); err == nil || !strings.Contains(err.Error(), "cannot be known") {
		t.Errorf("a configuration file that is not there: %v", err)
	}
	write("config.yaml", "options:\n  export:\n    splunk:\n      url: https://splunk.example:8088\n")
	if s, err := read(now); s != nil || err != nil {
		t.Errorf("a configuration that names no scope: %v, %v", s, err)
	}
	write("config.yaml", "options:\n  export:\n    scope: scope.yaml\n")
	if _, err := read(now); err == nil {
		t.Error("a scope file that is not there was no error")
	}
	write("scope.yaml", "name: Q1 external test\nfrom: 2026-01-01\nuntil: 2026-03-31\nin:\n  - owasp.org\n")
	if s, err := read(now); err != nil || s == nil || s.Name != "Q1 external test" {
		t.Errorf("the configured scope: %v, %v", s, err)
	}
	if _, err := read(now.AddDate(1, 0, 0)); err == nil || !strings.Contains(err.Error(), "Q1 external test") {
		t.Errorf("a year after the engagement: %v", err)
	}
	// changed while the server runs: the next answer is held to it
	write("scope.yaml", "name: Standing scope\nin:\n  - owasp.org\n")
	if s, err := read(now.AddDate(1, 0, 0)); err != nil || s == nil || s.Name != "Standing scope" {
		t.Errorf("the scope as it is now: %v, %v", s, err)
	}
}

// An answer is the summary and the file; a file too large for an answer
// is not given in part, and the summary says what to do.
func TestAimAnswer(t *testing.T) {
	write := func(text string) func(io.Writer) error {
		return func(w io.Writer) error {
			_, err := io.WriteString(w, text)
			return err
		}
	}
	made := aim.Made{Write: write("www.acme.example\n"), Holds: "Targets for acme.example: names 1",
		Left: []string{"2 out of scope"}, Notes: []string{"a note"}, Partial: []string{"the lens stopped early"}}
	out, file, err := aimAnswer(made, "acme.example", "targets.txt", nil)
	if err != nil || file != "www.acme.example\n" || out["bytes"] != len(file) || out["file_name"] != "targets.txt" ||
		!strings.Contains(out["scope"].(string), "nothing limits") || out["too_large"] != nil ||
		len(out["left_out"].([]string)) != 1 || len(out["notes"].([]string)) != 1 || len(out["partial"].([]string)) != 1 {
		t.Errorf("the answer: %v, %q, %v", out, file, err)
	}
	scope, err := engagement.Parse([]byte("in:\n  - acme.example\n"), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	out, _, _ = aimAnswer(aim.Made{Write: write("x\n")}, "acme.example", "targets.txt", scope)
	if out["scope"] != "Held to the scope of the configured scope file" || out["left_out"] != nil || out["notes"] != nil ||
		out["partial"] != nil {
		t.Errorf("a scope without a name: %v", out)
	}
	large := aim.Made{Write: write(strings.Repeat("a.acme.example\n", exportFileMost/15+1))}
	out, file, err = aimAnswer(large, "acme.example", "targets.txt", scope)
	if err != nil || file != "" || out["too_large"] == nil || out["bytes"].(int) <= exportFileMost ||
		strings.Contains(out["note"].(string), "follows") {
		t.Errorf("a file too large: %v, %d bytes given, %v", out, len(file), err)
	}
	if _, _, err := aimAnswer(aim.Made{Write: func(io.Writer) error { return errors.New("no") }}, "x", "y", nil); err == nil {
		t.Error("a file that could not be written was answered")
	}

	at := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	for _, a := range []aimArgs{{SinceDays: -1}, {SinceDays: exportToolDays + 1}, {SinceDays: 7, AnyAge: true}} {
		if _, err := a.since(at); err == nil {
			t.Errorf("%+v was taken", a)
		}
	}
	if since, err := (aimArgs{AnyAge: true}).since(at); err != nil || !since.IsZero() {
		t.Errorf("any age: %v, %v", since, err)
	}
	if since, err := (aimArgs{SinceDays: 7}).since(at); err != nil || !since.Equal(at.AddDate(0, 0, -7)) {
		t.Errorf("seven days: %v, %v", since, err)
	}
	if since, err := (aimArgs{}).since(at); err != nil || since.IsZero() {
		t.Errorf("the default: %v, %v", since, err)
	}
}
