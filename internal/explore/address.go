// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package explore

import (
	"context"
	"errors"
	"maps"
	"slices"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// AddressFill is the window filled with what is at a street address: the
// address, its position, the organizations listed at it and their websites.
// An organization is tied to the address by the stored relations of its tie,
// drawn as stored: its own address relation (Organization --legal_address-->
// StreetAddress, or hq_address or street_address), or a ContactRecord's
// (ContactRecord --street_address--> StreetAddress and ContactRecord
// --organization--> Organization), with the ContactRecord drawn too. Listed
// holds each tie with the collectors that listed it; a tie whose relations
// could not be drawn is marked so (Drawn false), for the explorer to draw a
// "listed at" line of its own instead.
type AddressFill struct {
	Root   Node             `json:"root"`
	Nodes  []Node           `json:"nodes"`
	Edges  []Edge           `json:"edges"`
	Listed []ListedAt       `json:"listed"`
	View   lens.AddressView `json:"view"`
}

// ListedAt is one organization tied to the address, as a line to draw.
type ListedAt struct {
	Org       string   `json:"org"`
	Via       string   `json:"via"`
	Principal bool     `json:"principal,omitempty"`
	Sources   []string `json:"sources,omitempty"`
	// Drawn is set when the tie's stored relations are among Edges.
	Drawn bool `json:"drawn,omitempty"`
}

// Address fills the window with what is at a street address (lens.AtAddress).
func (e Explorer) Address(ctx context.Context, id string) (AddressFill, error) {
	root, err := e.Asset(ctx, id)
	if err != nil {
		return AddressFill{}, err
	}
	if root.Type != "StreetAddress" {
		return AddressFill{}, errors.New("what is at an address is drawn from a StreetAddress")
	}

	v, err := lens.AtAddress(ctx, e.Graph, e.Schema, root, lens.LensLimits{})
	if err != nil {
		return AddressFill{}, err
	}

	f := AddressFill{Root: NodeOf(root), Nodes: []Node{}, Edges: []Edge{}, Listed: []ListedAt{}, View: v}
	seen := map[string]bool{root.ID: true}
	node := func(n Node) {
		if !seen[n.ID] {
			seen[n.ID] = true
			f.Nodes = append(f.Nodes, n)
		}
	}

	if p := v.Position; p != nil {
		node(NodeOf(p.Asset))
		f.Edges = append(f.Edges, Edge{ID: p.Edge, From: root.ID, To: p.ID, Label: "geolocation"})
	}
	for _, o := range v.Orgs {
		node(NodeOf(o.Asset))
		l := ListedAt{Org: o.ID, Via: o.Via, Principal: o.Principal, Sources: o.Sources}
		l.Drawn = e.drawTie(ctx, root.ID, o.ID, o.Path, &f, node)
		f.Listed = append(f.Listed, l)
		for _, w := range o.Websites {
			node(NodeOf(w.Asset))
			f.Edges = append(f.Edges, Edge{ID: w.Edge, From: o.ID, To: w.ID, Label: "website", Detail: w.Page})
		}
	}
	return f, nil
}

// drawTie adds the stored relations tying an organization to the address,
// and the ContactRecord between them, as stored. It reports false, adding
// nothing, when they do not join the organization to the address: the
// explorer then draws a line of its own.
func (e Explorer) drawTie(ctx context.Context, addrID, orgID string, path []graph.WitnessEdge, f *AddressFill,
	node func(Node)) bool {
	if len(path) == 0 {
		return false
	}
	// the relations must join the two, through assets that are stored
	ends := map[string]bool{}
	for _, w := range path {
		if w.EdgeID == "" || w.FromID == "" || w.ToID == "" {
			return false
		}
		ends[w.FromID], ends[w.ToID] = true, true
	}
	if !ends[addrID] || !ends[orgID] {
		return false
	}
	var between []Node
	for _, id := range slices.Sorted(maps.Keys(ends)) {
		if id == addrID || id == orgID {
			continue
		}
		a, err := e.Asset(ctx, id)
		if err != nil {
			return false
		}
		between = append(between, NodeOf(a))
	}
	for _, n := range between {
		node(n)
	}
	for _, w := range path {
		f.Edges = append(f.Edges, Edge{ID: w.EdgeID, From: w.FromID, To: w.ToID, Label: w.Label, Type: w.RelationType})
	}
	return true
}

// FindAddress finds a stored street address by its ID or as it is written
// (lens.FindAddress), and otherwise by the text a stored address holds, so
// "100 Main" finds 100 MAIN ST. Several matches are returned as nodes for
// the caller to choose from.
func (e Explorer) FindAddress(ctx context.Context, text string, fields []graph.AssetSearchSchema) (graph.Asset,
	[]Node, error) {
	a, several, err := lens.FindAddress(ctx, e.Graph, text)
	if err == nil {
		var nodes []Node
		for _, c := range several {
			nodes = append(nodes, NodeOf(c))
		}
		return a, nodes, nil
	}
	if !errors.Is(err, lens.ErrAddressNotStored) {
		return graph.Asset{}, nil, err
	}

	hits, serr := e.Search(ctx, text, []string{"StreetAddress"}, fields)
	if serr != nil || len(hits) == 0 {
		return graph.Asset{}, nil, err
	}
	if len(hits) == 1 {
		a, aerr := e.Asset(ctx, hits[0].ID)
		return a, nil, aerr
	}
	var nodes []Node
	for _, h := range hits {
		nodes = append(nodes, h.Node)
	}
	return graph.Asset{}, nodes, nil
}
