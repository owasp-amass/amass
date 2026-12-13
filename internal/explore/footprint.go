// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package explore

import (
	"context"
	"errors"

	"github.com/owasp-amass/amass/v5/internal/lens"
)

// Footprint bounds.
const (
	// DefaultFootprint and MaxFootprint are how many assets a footprint
	// fills the explorer's window with.
	DefaultFootprint = 1500
	MaxFootprint     = 3000
	// footprintSearch is how many times the window's assets are searched
	// for, so that the window can hold them evenly by type
	// (lens.BalanceMatches).
	footprintSearch = 5
)

// FootprintView is what an asset controls, as the controlled-assets lens
// finds it: every asset in its footprint, each joined to it by the
// relations that put it there.
type FootprintView struct {
	Root  Node   `json:"root"`
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
	// Total is how many assets the lens found, and ByType how many of each
	// type; Nodes holds the first of them, at most the limit asked for.
	Total  int            `json:"total"`
	ByType map[string]int `json:"by_type"`
	// Truncated is set when the lens stopped early (Reason says why), or
	// when the footprint holds more assets than were asked for.
	Truncated bool   `json:"truncated,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// Footprint finds what an asset controls, up to limit assets
// (DefaultFootprint when 0, at most MaxFootprint).
func (e Explorer) Footprint(ctx context.Context, id string, limit int) (FootprintView, error) {
	if e.Schema == nil {
		return FootprintView{}, errors.New("the footprint needs the relationship semantics")
	}
	if limit <= 0 {
		limit = DefaultFootprint
	}
	limit = min(limit, MaxFootprint)

	root, err := e.Asset(ctx, id)
	if err != nil {
		return FootprintView{}, err
	}
	// more than the window holds, so that a type with many assets (a
	// site's URLs) does not fill it and leave out the others
	report, err := lens.SearchControlled(ctx, e.Graph, e.Schema, root, nil, limit*footprintSearch, lens.LensLimits{})
	if err != nil {
		return FootprintView{}, err
	}
	report = lens.BalanceMatches(report, limit)

	v := FootprintView{Root: NodeOf(root), Nodes: []Node{}, Edges: []Edge{}, Total: report.Footprint,
		ByType: report.FootprintTypes, Truncated: report.Truncated, Reason: report.Reason}
	seen := map[string]bool{root.ID: true}
	edges := map[string]bool{}
	for _, m := range report.Matches {
		for _, a := range m.Nodes {
			if seen[a.ID] {
				continue
			}
			if len(v.Nodes) >= limit {
				v.Truncated = true
				if v.Reason == "" {
					v.Reason = "the footprint holds more assets than the window"
				}
				continue
			}
			seen[a.ID] = true
			v.Nodes = append(v.Nodes, NodeOf(a))
		}
		for _, r := range m.Edges {
			if !edges[r.ID] && seen[r.FromID] && seen[r.ToID] {
				edges[r.ID] = true
				v.Edges = append(v.Edges, edgeOf(r))
			}
		}
	}
	return v, nil
}
