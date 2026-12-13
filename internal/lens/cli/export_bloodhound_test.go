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
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/bloodhound"
	"github.com/owasp-amass/amass/v5/internal/export/engagement"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// amass export bloodhound writes a domain's assets and findings as a
// graph BloodHound ingests, held to the scope, with the assets or the
// findings alone when one is asked for.
func TestExportBloodHound(t *testing.T) {
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	root := g.Assets["owasp.org"]
	type payload struct {
		Metadata map[string]string `json:"metadata"`
		Graph    struct {
			Nodes []bloodhound.Node `json:"nodes"`
			Edges []struct {
				Kind  string            `json:"kind"`
				Start map[string]string `json:"start"`
				End   map[string]string `json:"end"`
			} `json:"edges"`
		} `json:"graph"`
	}
	run := func(req exportRequest) (payload, string) {
		t.Helper()
		var out, errout bytes.Buffer
		d := delivery{format: export.FormatJSONL, out: &out, errout: &errout}
		if err := exportBloodHound(context.Background(), g, catalog, root, req, time.Time{}, d); err != nil {
			t.Fatal(err)
		}
		var p payload
		if err := json.Unmarshal(out.Bytes(), &p); err != nil {
			t.Fatalf("%v:\n%s", err, out.String())
		}
		return p, errout.String()
	}
	// node gives the node of a kind called name, and whether there is one
	node := func(p payload, kind, name string) (bloodhound.Node, bool) {
		for _, n := range p.Graph.Nodes {
			if n.Kinds[0] == kind && n.Properties["name"] == name {
				return n, true
			}
		}
		return bloodhound.Node{}, false
	}
	count := func(p payload, kind string) int {
		n := 0
		for _, node := range p.Graph.Nodes {
			if node.Kinds[0] == kind {
				n++
			}
		}
		return n
	}
	edge := func(p payload, kind string, from, to bloodhound.Node) bool {
		for _, e := range p.Graph.Edges {
			if e.Kind == kind && e.Start["value"] == from.ID && e.End["value"] == to.ID {
				return true
			}
		}
		return false
	}

	all, said := run(exportRequest{operation: "export-bloodhound"})
	subject, _ := node(all, bloodhound.KindSubject, "owasp.org")
	portal, okName := node(all, bloodhound.KindName, "portal.owasp.org")
	own, okOwn := node(all, bloodhound.KindAddress, "203.0.113.11")
	network, okNetwork := node(all, bloodhound.KindNetwork, "203.0.113.0/24")
	system, okSystem := node(all, bloodhound.KindSystem, "AS64500")
	service, okService := node(all, bloodhound.KindService, "portal.owasp.org:2222")
	if all.Metadata["source_kind"] != "Amass" || !okName || !okOwn || !okNetwork || !okSystem || !okService ||
		!strings.Contains(said, "BloodHound graph for owasp.org: nodes ") || strings.Contains(said, "Left out") {
		t.Fatalf("the graph: %d nodes, said %q", len(all.Graph.Nodes), said)
	}
	if !edge(all, bloodhound.EdgeHolds, subject, portal) || !edge(all, bloodhound.EdgeResolvesTo, portal, own) ||
		!edge(all, bloodhound.EdgeInNetwork, own, network) || !edge(all, bloodhound.EdgeAnnouncedBy, network, system) ||
		!edge(all, bloodhound.EdgeExposes, portal, service) || own.Properties["held"] != true {
		t.Errorf("how the subject's own assets connect: %+v", all.Graph.Edges)
	}
	// an address a name points at that the subject does not hold is in
	// the graph, not held, unless only the subject's own are asked for
	if count(all, bloodhound.KindAddress) != 2 {
		t.Errorf("%d addresses", count(all, bloodhound.KindAddress))
	}
	for _, n := range all.Graph.Nodes {
		if n.Kinds[0] == bloodhound.KindAddress && n.ID != own.ID && n.Properties["held"] != false {
			t.Errorf("an address the subject does not hold: %v", n.Properties)
		}
		if strings.Contains(n.ID, ":") || len(n.Kinds) != 1 {
			t.Errorf("node %q of %v", n.ID, n.Kinds)
		}
	}
	mine, said := run(exportRequest{operation: "export-bloodhound", own: true})
	if count(mine, bloodhound.KindAddress) != 1 || !strings.Contains(said, "1 not the subject's own") {
		t.Errorf("its own: %d addresses, said %q", count(mine, bloodhound.KindAddress), said)
	}

	// the assets alone, the findings alone, and nothing else
	assets, _ := run(exportRequest{operation: "export-bloodhound", include: "assets"})
	found, _ := run(exportRequest{operation: "export-bloodhound", include: "findings"})
	if count(assets, bloodhound.KindFinding) != 0 || count(assets, bloodhound.KindName) == 0 ||
		count(assets, bloodhound.KindName) > count(all, bloodhound.KindName) ||
		count(found, bloodhound.KindNetwork) != 0 || count(found, bloodhound.KindFinding) != count(all, bloodhound.KindFinding) {
		t.Errorf("assets alone: %d findings, %d of %d names; findings alone: %d networks, %d of %d findings",
			count(assets, bloodhound.KindFinding), count(assets, bloodhound.KindName), count(all, bloodhound.KindName),
			count(found, bloodhound.KindNetwork), count(found, bloodhound.KindFinding), count(all, bloodhound.KindFinding))
	}
	// a name is among the assets when the subject holds it; one that a
	// finding alone brings (another party's) is marked as not held, and
	// the subject has no edge to it
	for _, n := range all.Graph.Nodes {
		if n.Kinds[0] != bloodhound.KindName {
			continue
		}
		_, asset := node(assets, bloodhound.KindName, n.Properties["name"].(string))
		if asset != (n.Properties["held"] == true) || asset != edge(all, bloodhound.EdgeHolds, subject, n) {
			t.Errorf("the name %v: among the assets %v, held by an edge %v", n.Properties, asset,
				edge(all, bloodhound.EdgeHolds, subject, n))
		}
	}
	var sink bytes.Buffer
	d := delivery{format: export.FormatJSONL, out: &sink, errout: &sink}
	if err := exportBloodHound(context.Background(), g, catalog, root, exportRequest{include: "people"}, time.Time{},
		d); err == nil || !strings.Contains(err.Error(), "a BloodHound graph holds") {
		t.Errorf("a graph of people: %v", err)
	}

	// a scope: a name that is out is no node, and neither is its service
	scope, err := engagement.Parse([]byte("name: Q1 external test\nout:\n  - portal.owasp.org\n"), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	held, said := run(exportRequest{operation: "export-bloodhound", scope: scope})
	_, name := node(held, bloodhound.KindName, "portal.owasp.org")
	_, listens := node(held, bloodhound.KindService, "portal.owasp.org:2222")
	_, www := node(held, bloodhound.KindName, "www.owasp.org")
	if name || listens || !www || !strings.Contains(said, "Held to the scope of Q1 external test") ||
		!strings.Contains(said, " out of scope") {
		t.Errorf("the graph in scope: portal %v, its service %v, www %v, said %q", name, listens, www, said)
	}
}

// A BloodHound graph is held to a scope like the other exports that aim
// tools, is sent nowhere, and holds the assets, the findings or both.
func TestExportBloodHoundRequest(t *testing.T) {
	graph := func(req exportRequest, d delivery) error {
		req.operation = "export-bloodhound"
		if d.format == "" {
			d.format = export.FormatJSONL
		}
		return req.check(d)
	}
	for name, err := range map[string]error{
		"a graph of names":    graph(exportRequest{include: "names"}, delivery{}),
		"a graph sent":        graph(exportRequest{}, delivery{to: "splunk"}),
		"a graph as CSV":      graph(exportRequest{}, delivery{format: export.FormatCSV}),
		"a graph with a mark": graph(exportRequest{tlp: "amber"}, delivery{}),
		"a graph applied":     graph(exportRequest{apply: true}, delivery{}),
		"a layer of findings": exportRequest{operation: "export-navigator", include: "findings"}.check(delivery{format: export.FormatJSONL}),
		"targets of findings": exportRequest{operation: "export-targets", include: "findings"}.check(delivery{format: export.FormatJSONL}),
		"an Nmap file of all": exportRequest{operation: "export-nmap", include: "all"}.check(delivery{format: export.FormatJSONL}),
		"a Burp scope of all": exportRequest{operation: "export-burp", include: "all"}.check(delivery{format: export.FormatJSONL}),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
	for name, err := range map[string]error{
		"a graph":                 graph(exportRequest{}, delivery{}),
		"a graph of the findings": graph(exportRequest{include: "findings", own: true, since: "all"}, delivery{path: "x"}),
		"a graph held to a scope": graph(exportRequest{include: "assets", scopePath: "scope.yaml"}, delivery{}),
		"a Burp scope, as it was": exportRequest{operation: "export-burp", include: "names,addresses"}.check(delivery{format: export.FormatJSONL}),
		"an Nmap file, as it was": exportRequest{operation: "export-nmap"}.check(delivery{format: export.FormatJSONL}),
	} {
		if err != nil {
			t.Errorf("%s was refused: %v", name, err)
		}
	}
	if !aimedOps["export-bloodhound"] {
		t.Error("a graph is not held to the scope file")
	}
}

// The extension definition is written without a subject, to a file or to
// standard output, and only for amass export bloodhound.
func TestWriteDefinition(t *testing.T) {
	var out bytes.Buffer
	if err := writeDefinition("export-bloodhound", "", "", "", &out); err != nil {
		t.Fatal(err)
	}
	var d bloodhound.Definition
	if err := json.Unmarshal(out.Bytes(), &d); err != nil || d.Schema.Namespace != bloodhound.Namespace ||
		len(d.NodeKinds) == 0 || len(d.Queries) == 0 {
		t.Errorf("the definition: %v\n%s", err, out.String())
	}
	path := filepath.Join(t.TempDir(), "amass-extension.json")
	if err := writeDefinition("export-bloodhound", "", "", path, &out); err != nil {
		t.Fatal(err)
	}
	if written, err := os.ReadFile(path); err != nil || !bytes.Equal(written, out.Bytes()) {
		t.Errorf("the file: %v", err)
	}
	for name, err := range map[string]error{
		"for a target list": writeDefinition("export-targets", "", "", "", &out),
		"for a domain":      writeDefinition("export-bloodhound", "owasp.org", "", "", &out),
		"for an org":        writeDefinition("export-bloodhound", "", "OWASP Foundation", "", &out),
	} {
		if err == nil {
			t.Errorf("a definition %s was written", name)
		}
	}
}
