// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package viz draws for the visualize tool: an organization's footprint (the
// controlled-assets lens's assets and witness relations), its horizontal
// correlation (the domains tied to it, by ring) or its infrastructure, as
// nodes and edges written as a Mermaid diagram or a file for another tool
// (graph JSON, GraphML, Cytoscape JSON, Graphviz DOT or GEXF); and the graph
// explorer page, which travels through the whole graph.
package viz

// Edge is a relation between two nodes of a drawing.
type Edge struct {
	From, To int
	Label    string
	Title    string
	// Kind is what an edge that is not a stored relation stands for: the
	// horizontal signal that ties a domain to an organization in the
	// correlation view.
	Kind string
	// Derived marks an edge that stands for several stored relations, or
	// for none, rather than for one: Label is then the view's own name for
	// it and Title the stored relations it stands for. Any other edge is
	// drawn with its stored relation's label, from and to as stored.
	Derived bool
}

// Node is an asset in a drawing.
type Node struct {
	ID    int
	Type  string
	Label string
	Title string
	// Ring places a node in the correlation view (RingOrganization,
	// RingInScope, ...); it is empty in a footprint drawing.
	Ring string
	// Score is a candidate domain's confidence (0 to 100), when it has one.
	Score int
	// Layer places a node in the infrastructure view (LayerName,
	// LayerAddress, ...), and Group names the party hosting it, which
	// colors it.
	Layer string
	Group string
	// AssetID is the stored asset a node is, when the drawing knows it (an
	// infrastructure view's holding organization).
	AssetID string
}
