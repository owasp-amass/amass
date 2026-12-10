// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package explore

import (
	"context"
	"errors"
	"sort"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// NeighborQuery asks for a page of an asset's neighbours.
type NeighborQuery struct {
	ID string `json:"id"`
	// Direction is "out", "in" or "both" (the default).
	Direction string `json:"direction,omitempty"`
	// Types and Labels keep only the neighbours of those asset types, reached
	// by relations with those labels; empty keeps all.
	Types  []string `json:"types,omitempty"`
	Labels []string `json:"labels,omitempty"`
	// Offset is where the page starts among the neighbours kept; Limit its
	// size (DefaultPage when 0, at most MaxPage).
	Offset int `json:"offset,omitempty"`
	Limit  int `json:"limit,omitempty"`
}

// NeighborPage is a page of an asset's neighbours and the relationships to
// them, with counts of all of them, so the explorer can say what it does not
// show.
type NeighborPage struct {
	Focus Node   `json:"focus"`
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
	// Total is how many neighbours the filters keep; Next is the offset of
	// the next page, 0 after the last.
	Total int `json:"total"`
	Next  int `json:"next,omitempty"`
	// ByType and ByLabel count every neighbour read, before the filters, by
	// asset type and by relation label ("out:label" or "in:label").
	ByType  map[string]int `json:"by_type"`
	ByLabel map[string]int `json:"by_label"`
	// Capped is set when the asset has more relationships than one request
	// reads (MaxNeighborEdges in each direction): the counts are of those
	// read.
	Capped bool `json:"capped,omitempty"`
}

// neighbor is one asset next to the focus and the relationships joining
// them.
type neighbor struct {
	asset graph.Asset
	edges []graph.Relation
	// labels are the relationships' labels, by direction.
	labels []string
}

// Neighbors returns a page of an asset's neighbours.
func (e Explorer) Neighbors(ctx context.Context, q NeighborQuery) (NeighborPage, error) {
	dirs, err := directions(q.Direction)
	if err != nil {
		return NeighborPage{}, err
	}
	if q.Offset < 0 {
		return NeighborPage{}, errors.New("offset is 0 or more")
	}
	limit := q.Limit
	if limit <= 0 {
		limit = DefaultPage
	}
	limit = min(limit, MaxPage)

	focus, err := e.Asset(ctx, q.ID)
	if err != nil {
		return NeighborPage{}, err
	}
	page := NeighborPage{Focus: NodeOf(focus), Nodes: []Node{}, Edges: []Edge{}, ByType: map[string]int{},
		ByLabel: map[string]int{}}

	byID := map[string]*neighbor{}
	var order []string
	for _, dir := range dirs {
		rels, more, err := e.relationsOf(ctx, focus.ID, dir, MaxNeighborEdges)
		if err != nil {
			return NeighborPage{}, err
		}
		page.Capped = page.Capped || more
		for _, r := range rels {
			other := r.ToID
			if dir == "in" {
				other = r.FromID
			}
			if other == "" || other == focus.ID {
				continue
			}
			n := byID[other]
			if n == nil {
				n = &neighbor{}
				byID[other] = n
				order = append(order, other)
			}
			n.edges = append(n.edges, r)
			n.labels = append(n.labels, dir+":"+r.Label)
		}
	}

	read := e.assets(ctx, order)
	var kept []*neighbor
	for _, id := range order {
		a, ok := read[id]
		if !ok {
			continue
		}
		n := byID[id]
		n.asset = a
		page.ByType[a.Type]++
		labelOK := false
		for i, l := range n.labels {
			page.ByLabel[l]++
			if has(q.Labels, n.edges[i].Label) {
				labelOK = true
			}
		}
		if has(q.Types, a.Type) && labelOK {
			kept = append(kept, n)
		}
	}

	// a stable order, so pages do not overlap: by type, then by label
	sort.SliceStable(kept, func(i, j int) bool {
		a, b := kept[i].asset, kept[j].asset
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		if la, lb := graph.AssetLabel(a), graph.AssetLabel(b); la != lb {
			return la < lb
		}
		return a.ID < b.ID
	})
	page.Total = len(kept)
	if q.Offset >= len(kept) {
		return page, nil
	}
	end := min(q.Offset+limit, len(kept))
	for _, n := range kept[q.Offset:end] {
		page.Nodes = append(page.Nodes, NodeOf(n.asset))
		for _, r := range n.edges {
			if has(q.Labels, r.Label) {
				page.Edges = append(page.Edges, edgeOf(r))
			}
		}
	}
	if end < len(kept) {
		page.Next = end
	}
	return page, nil
}
