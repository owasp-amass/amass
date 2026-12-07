// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package viz

import (
	"bytes"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

func infraReport() lens.NetworkReport {
	return lens.NetworkReport{
		Root: graph.Asset{ID: "1", Type: "FQDN", Key: "acme.example", Content: map[string]any{"name": "acme.example"}},
		Hosting: []lens.HostingShare{
			{Party: "Example CDN", Names: 2, Networks: []string{"198.51.100.0/24"}},
			{Party: "own", Own: true, Names: 1, Networks: []string{"192.0.2.0/24"}},
		},
		Paths: []lens.HostingPath{
			{Name: "acme.example", Address: "198.51.100.7", CIDR: "198.51.100.0/24", ASN: "AS64500",
				Party: "Example CDN", Region: "us-east-1", Service: "CDN"},
			{Name: "www.acme.example", Aliases: []string{"acme.cdn.example"}, Address: "198.51.100.7",
				CIDR: "198.51.100.0/24", ASN: "AS64500", Party: "Example CDN"},
			{Name: "vpn.acme.example", Address: "192.0.2.10", CIDR: "192.0.2.0/24", Party: "own", Own: true},
			{Name: "shop.acme.example", Aliases: []string{"shops.saas.example"}, Party: "Example SaaS"},
		},
	}
}

// Each name reaches its hosting through its aliases, address, network,
// autonomous system and party, each drawn once in its layer and colored by
// the party hosting it.
func TestInfrastructureGraph(t *testing.T) {
	nodes, edges := InfrastructureGraph(infraReport())
	at := map[string]Node{}
	for _, n := range nodes {
		at[n.Layer+"|"+n.Label] = n
	}
	for _, want := range []string{"domain|acme.example", "name|www.acme.example", "alias|acme.cdn.example",
		"address|198.51.100.7", "network|198.51.100.0/24", "autonomous_system|AS64500", "provider|Example CDN",
		"provider|own", "alias|shops.saas.example", "provider|Example SaaS"} {
		if _, ok := at[want]; !ok {
			t.Errorf("missing %s; nodes %+v", want, nodes)
		}
	}
	if _, ok := at["name|acme.example"]; ok {
		t.Error("the subject is drawn again as one of its names")
	}

	// the shared address, network, AS and provider are drawn once
	count := map[string]int{}
	for _, n := range nodes {
		count[n.Layer]++
	}
	if count[LayerAddress] != 2 || count[LayerNetwork] != 2 || count[LayerSystem] != 1 || count[LayerProvider] != 3 {
		t.Errorf("layers = %v", count)
	}
	seen := map[[2]int]bool{}
	for _, e := range edges {
		if seen[[2]int{e.From, e.To}] {
			t.Errorf("edge drawn twice: %+v", e)
		}
		seen[[2]int{e.From, e.To}] = true
	}

	cdn, own := at["address|198.51.100.7"], at["provider|own"]
	if NodeColor(cdn) != GroupColor("Example CDN") || NodeColor(own) != "#2e7d32" ||
		NodeColor(at["domain|acme.example"]) != "aqua" {
		t.Errorf("colors: %s %s %s", NodeColor(cdn), NodeColor(own), NodeColor(at["domain|acme.example"]))
	}
	if !strings.Contains(cdn.Title, "us-east-1 CDN") {
		t.Errorf("address title = %q", cdn.Title)
	}
	if GroupColor("Example CDN") != GroupColor("example cdn") {
		t.Error("a party's color depends on its case")
	}

	m := MermaidInfrastructure(infraReport())
	if !strings.Contains(m, `root["acme.example"]`) || !strings.Contains(m, `p0["Example CDN (1 network(s))"]`) ||
		!strings.Contains(m, `p1["own networks (1 network(s))"]`) || !strings.Contains(m, `root -->|"2 name(s)"| p0`) {
		t.Errorf("mermaid:\n%s", m)
	}
}

// The 3D page stacks the infrastructure layers and carries each node's
// layer and group, and its title only as JSON.
func TestWriteThreeInfrastructure(t *testing.T) {
	nodes, edges := InfrastructureGraph(infraReport())
	var buf bytes.Buffer
	if err := WriteThree(&buf, "n0nce", "infrastructure of acme.example", nodes, edges,
		InfrastructureLayers); err != nil {
		t.Fatal(err)
	}
	page := buf.String()
	for _, want := range []string{
		`var layers = ["domain","name","alias","address","network","autonomous_system","provider"];`,
		`"group":"Example CDN"`, `"layer":"address"`, `var title = "infrastructure of acme.example";`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %s", want)
		}
	}
	if strings.Contains(page, "innerHTML") || strings.Contains(page, ".nodeLabel('") {
		t.Error("the page inserts collected labels as HTML")
	}
}
