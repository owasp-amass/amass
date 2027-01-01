// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/explore"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/viz"
)

// maxInfrastructureNodes bounds the assets an infrastructure view gives.
const maxInfrastructureNodes = 3000

// infrastructureView is where an asset's names are hosted, as the explorer
// draws it: each name, alias, address, network, autonomous system and
// hosting party in its layer, with the party hosting it.
type infrastructureView struct {
	Root  explore.Node `json:"root"`
	Nodes []infraNode  `json:"nodes"`
	Edges []infraEdge  `json:"edges"`
	// Layers lists the layers from the subject down; Parties counts the
	// names each party hosts.
	Layers  []string       `json:"layers"`
	Parties map[string]int `json:"parties"`
	// Names counts the names that are hosted somewhere, and DrawnNames
	// those of them in the view.
	Names      int `json:"names"`
	DrawnNames int `json:"drawn_names"`
	// Truncated is set when the lens stopped early (Reason says why).
	Truncated bool   `json:"truncated,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// infraNode is one asset of the view. ID is the stored asset's ID, or
// "infra:<type>:<label>" for a name, address, network or autonomous system
// the database holds no single asset for. A holding organization is always
// a stored one: a party known by name only is not drawn. An asset is in the
// view once, in the first layer that names it, however many layers do.
type infraNode struct {
	explore.Node
	Layer  string `json:"layer"`
	Party  string `json:"party,omitempty"`
	Stored bool   `json:"stored"`
	// Addresses counts, for a network, the addresses in it the names
	// resolve to, and More those of them that are not in the view.
	Addresses int `json:"addresses,omitempty"`
	More      int `json:"more,omitempty"`
}

// infraEdge is one line of the view: a stored relation, by its label and
// direction, or a line of the view's own (Derived) standing for the stored
// relations Title names.
type infraEdge struct {
	From    string `json:"from"`
	To      string `json:"to"`
	Label   string `json:"label"`
	Title   string `json:"title,omitempty"`
	Derived bool   `json:"derived,omitempty"`
}

// infraField is the field a layer's label is looked up by.
var infraField = map[string][2]string{
	viz.LayerDomain:  {"FQDN", "name"},
	viz.LayerName:    {"FQDN", "name"},
	viz.LayerAlias:   {"FQDN", "name"},
	viz.LayerAddress: {"IPAddress", "address"},
	viz.LayerNetwork: {"Netblock", "cidr"},
	viz.LayerSystem:  {"AutonomousSystem", "number"},
}

// infrastructureOverlay finds where an asset's names are hosted, as the
// infrastructure view draws it, each asset matched to the stored one. It
// gives at most limit assets (maxInfrastructureNodes when it is 0), those
// of every network first, and leaves room among them for one group of the
// rest of each network's addresses.
func (v *VizLinks) infrastructureOverlay(ctx context.Context, id string, limit int) (infrastructureView, error) {
	report, err := infrastructureReport(ctx, v.shared(ctx), id)
	if err != nil {
		return infrastructureView{}, err
	}
	if limit <= 0 || limit > maxInfrastructureNodes {
		limit = maxInfrastructureNodes
	}
	report.Paths = viz.InfrastructureFit(report.Paths, max(limit-len(report.Carried), limit/2))
	nodes, edges := viz.InfrastructureGraph(report)
	names, given := map[string]bool{}, map[string]map[string]bool{}
	for _, p := range report.Paths {
		names[p.Name] = true
		if given[p.CIDR] == nil {
			given[p.CIDR] = map[string]bool{}
		}
		given[p.CIDR][p.Address] = true
	}

	out := infrastructureView{Root: explore.NodeOf(report.Root), Nodes: []infraNode{}, Edges: []infraEdge{},
		Layers: viz.InfrastructureLayers, Parties: map[string]int{}, Truncated: report.Truncated,
		Reason: report.Reason, Names: report.Resolved, DrawnNames: len(names)}
	for _, h := range report.Hosting {
		out.Parties[h.Party] = h.Names
	}
	resolver, _ := v.Runner.Graph.(graph.AssetResolver)
	ids := make([]string, len(nodes))
	listed := map[string]bool{report.Root.ID: true}
	for i, n := range nodes {
		if i == 0 {
			ids[i] = report.Root.ID
			out.Nodes = append(out.Nodes, infraNode{Node: explore.NodeOf(report.Root), Layer: n.Layer, Stored: true})
			continue
		}
		node := infraNode{Node: explore.Node{ID: "infra:" + n.Type + ":" + strings.ToLower(n.Label), Type: n.Type,
			Label: n.Label}, Layer: n.Layer, Party: n.Group}
		if n.AssetID != "" {
			// a holding organization is the stored one, or is not drawn
			a, err := v.Runner.Graph.GetAsset(ctx, n.AssetID)
			if err != nil || a.ID == "" {
				continue
			}
			node.Node, node.Stored = explore.NodeOf(a), true
		} else if a, ok := storedAsset(ctx, resolver, n.Layer, n.Label); ok {
			node.Node, node.Stored = explore.NodeOf(a), true
			node.Label = n.Label
		}
		if n.Layer == viz.LayerNetwork {
			node.Addresses = report.Carried[n.Label]
			node.More = node.Addresses - len(given[n.Label])
		}
		ids[i] = node.ID
		if listed[node.ID] {
			continue
		}
		listed[node.ID] = true
		out.Nodes = append(out.Nodes, node)
	}
	for _, e := range edges {
		if e.From < len(ids) && e.To < len(ids) && ids[e.From] != "" && ids[e.To] != "" {
			out.Edges = append(out.Edges, infraEdge{From: ids[e.From], To: ids[e.To], Label: e.Label, Title: e.Title,
				Derived: e.Derived})
		}
	}
	return out, nil
}

// storedAsset finds the one stored asset a layer's label names.
func storedAsset(ctx context.Context, resolver graph.AssetResolver, layer, label string) (graph.Asset, bool) {
	f, ok := infraField[layer]
	if resolver == nil || !ok || label == "" {
		return graph.Asset{}, false
	}
	value := label
	if f[0] == "AutonomousSystem" {
		value = strings.TrimPrefix(strings.ToUpper(label), "AS")
	}
	res, err := resolver.ResolveAsset(ctx, graph.AssetSelector{Type: f[0], Field: f[1], Value: value}, 2)
	if err != nil || len(res.Candidates) != 1 {
		return graph.Asset{}, false
	}
	return res.Candidates[0].Asset, true
}
