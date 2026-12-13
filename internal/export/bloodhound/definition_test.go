// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package bloodhound

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"text/template"
)

// The definition declares every kind of node and edge a graph holds,
// each in the Amass namespace, as BloodHound's checks of an uploaded
// definition require; a path follows the edges from the subject down to
// its findings and no other; and every panel and query is one BloodHound
// takes.
func TestDefinition(t *testing.T) {
	d := NewDefinition()
	if d.Schema.Namespace != "Amass" || d.Schema.Name == "" || !regexp.MustCompile(`^v\d+\.\d+\.\d+$`).MatchString(d.Schema.Version) {
		t.Errorf("the schema: %+v", d.Schema)
	}
	prefixed := func(name string) bool { return strings.HasPrefix(name, d.Schema.Namespace+"_") && len(name) > 6 }
	nodes := map[string]bool{}
	for _, k := range d.NodeKinds {
		if !prefixed(k.Name) || nodes[k.Name] || !regexp.MustCompile(`^#[0-9A-F]{6}$`).MatchString(k.Color) ||
			k.Icon == "" || !k.IsDisplayKind || len(k.Info) == 0 {
			t.Errorf("the node kind %+v", k)
		}
		nodes[k.Name] = true
		checkPanels(t, k.Name, k.Info)
	}
	for _, kind := range []string{KindSubject, KindName, KindAddress, KindNetwork, KindSystem, KindService, KindFinding} {
		if !nodes[kind] {
			t.Errorf("%s is not declared", kind)
		}
	}
	follow := map[string]bool{}
	for _, k := range d.RelationshipKinds {
		if !prefixed(k.Name) || nodes[k.Name] {
			t.Errorf("the edge kind %+v", k)
		}
		follow[k.Name] = k.IsTraversable
		checkPanels(t, k.Name, k.Info)
	}
	want := map[string]bool{EdgeHolds: true, EdgeResolvesTo: true, EdgeExposes: true, EdgeHasFinding: true,
		EdgeInNetwork: false, EdgeAnnouncedBy: false, EdgeAffects: false}
	if len(follow) != len(want) {
		t.Errorf("%d edge kinds, want %d", len(follow), len(want))
	}
	for kind, traversable := range want {
		if got, ok := follow[kind]; !ok || got != traversable {
			t.Errorf("%s is traversable %v, want %v", kind, got, traversable)
		}
	}
	if len(d.Environments) != 1 || d.Environments[0].EnvironmentKind != KindSubject ||
		d.Environments[0].SourceKind != SourceKind || nodes[SourceKind] || follow[SourceKind] {
		t.Errorf("the environment: %+v", d.Environments)
	}
	keys := map[string]bool{}
	for _, q := range d.Queries {
		upper := strings.ToUpper(q.Query)
		if !prefixed(q.Key) || keys[q.Key] || q.Name == "" || !strings.HasPrefix(upper, "MATCH ") ||
			!strings.Contains(upper, " RETURN ") {
			t.Errorf("the query %+v", q)
		}
		for _, verb := range []string{"CREATE", "MERGE", "DELETE", "SET ", "REMOVE"} {
			if strings.Contains(upper, verb) {
				t.Errorf("the query %s changes the graph: %s", q.Key, q.Query)
			}
		}
		for _, kind := range regexp.MustCompile(`Amass_[A-Za-z]+`).FindAllString(q.Query, -1) {
			if _, ok := follow[kind]; !ok && !nodes[kind] {
				t.Errorf("the query %s names %s, which is not declared", q.Key, kind)
			}
		}
		keys[q.Key] = true
	}

	var written bytes.Buffer
	if err := WriteDefinition(&written); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(written.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"schema", "node_kinds", "relationship_kinds", "environments", "relationship_findings",
		"queries"} {
		if _, ok := doc[field]; !ok {
			t.Errorf("the definition has no %s", field)
		}
	}
	if strings.Contains(written.String(), "acme") || strings.Contains(written.String(), "owasp.org") {
		t.Error("the definition names a subject")
	}
	if path := os.Getenv("AMASS_BLOODHOUND_DEFINITION"); path != "" {
		if err := os.WriteFile(path, written.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// checkPanels checks the panels of a kind as BloodHound does: keys of
// lower-case letters, digits, - and _, a title, positions not shared,
// and content that is a Go template that parses and that renders over a
// node's properties, whether or not the node has them.
func checkPanels(t *testing.T, kind string, panels map[string]Panel) {
	t.Helper()
	positions := map[int]bool{}
	for key, p := range panels {
		if !regexp.MustCompile(`^[a-z0-9_-]{1,128}$`).MatchString(key) || strings.TrimSpace(p.Title) == "" ||
			p.Position < 0 || positions[p.Position] {
			t.Errorf("%s: the panel %q %+v", kind, key, p)
		}
		positions[p.Position] = true
		tmpl, err := template.New(key).Parse(p.Markdown.Content)
		if err != nil {
			t.Errorf("%s: the panel %q does not parse: %v", kind, key, err)
			continue
		}
		for _, props := range []map[string]any{{}, {"name": "x", "severity": "high", "held": false, "fix": "y",
			"knownexploited": true, "port": 443}} {
			var out bytes.Buffer
			if err := tmpl.Execute(&out, map[string]any{"Properties": props, "NodeID": 1}); err != nil {
				t.Errorf("%s: the panel %q does not render: %v", kind, key, err)
			}
		}
	}
}
