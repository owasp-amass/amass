// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package viz

import (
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
			{Party: lens.UnattributedAddresses, Names: 1, Networks: []string{"203.0.113.0/24"}},
		},
		Paths: []lens.HostingPath{
			{Name: "acme.example", Address: "198.51.100.7", CIDR: "198.51.100.0/24", ASN: "AS64500",
				Party: "Example CDN", Region: "us-east-1", Service: "CDN", Holder: "Example CDN", HolderID: "org-cdn"},
			{Name: "www.acme.example", Aliases: []string{"acme.cdn.example"}, Address: "198.51.100.7",
				CIDR: "198.51.100.0/24", ASN: "AS64500", Party: "Example CDN", Holder: "Example CDN",
				HolderID: "org-cdn"},
			{Name: "vpn.acme.example", Address: "192.0.2.10", CIDR: "192.0.2.0/24", Party: "own", Own: true,
				Holder: "Acme Example", HolderID: "org-acme"},
			// known only by a domain, and by a statement: no organization
			{Name: "shop.acme.example", Aliases: []string{"shops.saas.example"}, Party: "saas.example"},
			{Name: "old.acme.example", Address: "203.0.113.9", CIDR: "203.0.113.0/24",
				Party: lens.UnattributedAddresses},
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
		"provider|Acme Example", "alias|shops.saas.example", "network|203.0.113.0/24"} {
		if _, ok := at[want]; !ok {
			t.Errorf("missing %s; nodes %+v", want, nodes)
		}
	}
	if _, ok := at["name|acme.example"]; ok {
		t.Error("the subject is drawn again as one of its names")
	}
	// a party no stored organization stands for is drawn as none, and the
	// subject's own space is held by its own organization, not by "own"
	for _, label := range []string{"own", "saas.example", lens.UnattributedAddresses} {
		if _, ok := at["provider|"+label]; ok {
			t.Errorf("%q is drawn as an organization", label)
		}
	}
	if at["provider|Example CDN"].AssetID != "org-cdn" || at["provider|Acme Example"].AssetID != "org-acme" {
		t.Errorf("holders = %+v %+v", at["provider|Example CDN"], at["provider|Acme Example"])
	}
	for _, e := range edges {
		if nodes[e.From].Label == "203.0.113.0/24" || nodes[e.From].Label == "shops.saas.example" {
			t.Errorf("the path goes on past the data: %+v", e)
		}
	}

	// the shared address, network, AS and provider are drawn once
	count := map[string]int{}
	for _, n := range nodes {
		count[n.Layer]++
	}
	if count[LayerAddress] != 3 || count[LayerNetwork] != 3 || count[LayerSystem] != 1 || count[LayerProvider] != 2 {
		t.Errorf("layers = %v", count)
	}
	seen := map[[2]int]bool{}
	for _, e := range edges {
		if seen[[2]int{e.From, e.To}] {
			t.Errorf("edge drawn twice: %+v", e)
		}
		seen[[2]int{e.From, e.To}] = true
	}

	cdn, own := at["address|198.51.100.7"], at["provider|Acme Example"]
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
		!strings.Contains(m, `p1["Acme Example (1 network(s))"]`) || !strings.Contains(m, `root -->|"2 name(s)"| p0`) {
		t.Errorf("mermaid:\n%s", m)
	}
	// a party no stored organization stands for gets no box
	if strings.Contains(m, "own networks") || strings.Contains(m, lens.UnattributedAddresses) || strings.Contains(m, "p2") {
		t.Errorf("mermaid draws a party that is no stored organization:\n%s", m)
	}
}
