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
			{Party: "Acme Example", Own: true, Names: 1, Networks: []string{"192.0.2.0/24"}},
			{Party: lens.UnattributedAddresses, Names: 1, Networks: []string{"203.0.113.0/24"}},
		},
		Paths: []lens.HostingPath{
			{Name: "acme.example", Address: "198.51.100.7", CIDR: "198.51.100.0/24", ASN: "AS64500",
				Party: "Example CDN", Region: "us-east-1", Service: "CDN", Holder: "Example CDN", HolderID: "org-cdn"},
			{Name: "www.acme.example", Aliases: []string{"acme.cdn.example"}, Address: "198.51.100.7",
				CIDR: "198.51.100.0/24", ASN: "AS64500", Party: "Example CDN", Holder: "Example CDN",
				HolderID: "org-cdn"},
			{Name: "vpn.acme.example", Address: "192.0.2.10", CIDR: "192.0.2.0/24", Party: "Acme Example", Own: true,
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
	// subject's networks are held by its organization, not by "own"
	for _, label := range []string{"own", "saas.example", lens.UnattributedAddresses} {
		if _, ok := at["provider|"+label]; ok {
			t.Errorf("%q is drawn as an organization", label)
		}
	}
	if at["provider|Example CDN"].AssetID != "org-cdn" || at["provider|Acme Example"].AssetID != "org-acme" {
		t.Errorf("holders = %+v %+v", at["provider|Example CDN"], at["provider|Acme Example"])
	}
	// the path ends where the data does: the unattributed network only
	// holds its address, and the provider's alias leads nowhere
	for _, e := range edges {
		from, to := nodes[e.From].Label, nodes[e.To].Label
		if (from == "203.0.113.0/24" && to != "203.0.113.9") || to == "203.0.113.0/24" ||
			from == "shops.saas.example" {
			t.Errorf("the path goes on past the data: %s -%s-> %s", from, e.Label, to)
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
	if NodeColor(cdn) != GroupColor("Example CDN") || NodeColor(own) != GroupColor("Acme Example") ||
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

// Each step that is one stored relation is drawn with its Open Asset Model
// label and direction; only the steps that stand for several are the view's
// own, marked derived, with the stored relations they stand for.
func TestInfrastructureEdgesAreTheStoredRelations(t *testing.T) {
	nodes, edges := InfrastructureGraph(infraReport())
	got := map[string]Edge{}
	for _, e := range edges {
		got[nodes[e.From].Label+" -"+e.Label+"-> "+nodes[e.To].Label] = e
	}
	stored := []string{
		"acme.example -node-> www.acme.example",
		"www.acme.example -dns_record-> acme.cdn.example",
		"acme.cdn.example -dns_record-> 198.51.100.7",
		"acme.example -dns_record-> 198.51.100.7",
		"198.51.100.0/24 -contains-> 198.51.100.7",
		"AS64500 -announces-> 198.51.100.0/24",
		"192.0.2.0/24 -contains-> 192.0.2.10",
	}
	for _, want := range stored {
		e, ok := got[want]
		if !ok {
			t.Errorf("missing %s; edges %v", want, edgeKeys(got))
			continue
		}
		if e.Derived {
			t.Errorf("%s is drawn as the view's own", want)
		}
	}
	if e := got["acme.cdn.example -dns_record-> 198.51.100.7"]; e.Title != "dns_record (A or AAAA)" {
		t.Errorf("the address record's title = %q", e.Title)
	}

	for _, want := range []string{"198.51.100.0/24 -held_by-> Example CDN", "192.0.2.0/24 -held_by-> Acme Example"} {
		e, ok := got[want]
		if !ok || !e.Derived || !strings.Contains(e.Title, "--registration--> IPNetRecord") {
			t.Errorf("%s = %+v (present %v)", want, e, ok)
		}
	}
	// none of the view's old names is left
	for k, e := range got {
		for _, old := range []string{"cname", "resolves_to", "contained_in", "announced_by"} {
			if e.Label == old {
				t.Errorf("%s still uses the view's name %q", k, old)
			}
		}
	}

	// an organization reaches its names through its domains, not one
	// stored relation
	r := infraReport()
	r.Root = graph.Asset{ID: "org-acme", Type: "Organization", Key: "Acme Example",
		Content: map[string]any{"name": "Acme Example"}}
	nodes, edges = InfrastructureGraph(r)
	for _, e := range edges {
		if e.From == 0 && (e.Label != "holds" || !e.Derived) {
			t.Errorf("the organization's edge to %s = %+v", nodes[e.To].Label, e)
		}
	}

	// an address with an autonomous system but no stored network
	r = infraReport()
	r.Paths = []lens.HostingPath{{Name: "api.acme.example", Address: "198.51.100.8", ASN: "AS64500",
		Party: "Example CDN", Holder: "Example CDN", HolderID: "org-cdn"}}
	nodes, edges = InfrastructureGraph(r)
	got = map[string]Edge{}
	for _, e := range edges {
		got[nodes[e.From].Label+" -"+e.Label+"-> "+nodes[e.To].Label] = e
	}
	if e, ok := got["AS64500 -announces-> 198.51.100.8"]; !ok || !e.Derived {
		t.Errorf("an AS to an address with no stored network = %+v; edges %v", e, edgeKeys(got))
	}
	if e, ok := got["198.51.100.8 -held_by-> Example CDN"]; !ok || !e.Derived {
		t.Errorf("held_by from the address = %+v", e)
	}
}

func edgeKeys(m map[string]Edge) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
