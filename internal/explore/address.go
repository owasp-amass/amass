// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package explore

import (
	"context"
	"errors"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// AddressFill is the window filled with what is at a street address: the
// address, its position, the organizations listed at it and their websites.
// An organization is drawn tied to the address by a "listed at" line that
// stands for the stored path (StreetAddress ← ContactRecord --organization-->
// Organization, or the organization's own address relation); Listed holds
// those lines, with the collectors that listed each.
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
		f.Listed = append(f.Listed, ListedAt{Org: o.ID, Via: o.Via, Principal: o.Principal, Sources: o.Sources})
		for _, w := range o.Websites {
			node(NodeOf(w.Asset))
			f.Edges = append(f.Edges, Edge{ID: w.Edge, From: o.ID, To: w.ID, Label: "website", Detail: w.Page})
		}
	}
	return f, nil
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
