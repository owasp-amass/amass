// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package explore

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
)

// MaxLinked is the most assets one Links request takes: more than the
// explorer ever draws.
const MaxLinked = 6000

// Links returns the stored relations that join two of the drawn assets, one
// of them among fresh (all of them when fresh is empty). An asset's page of
// neighbours holds its own relations alone, so without these, two of its
// neighbours would be drawn as if nothing joined them.
func (e Explorer) Links(ctx context.Context, drawn, fresh []string) ([]Edge, error) {
	if len(drawn) > MaxLinked || len(fresh) > MaxLinked {
		return nil, fmt.Errorf("at most %d assets can be linked at once", MaxLinked)
	}
	if len(fresh) == 0 {
		fresh = drawn
	}
	in := map[string]bool{}
	for _, id := range drawn {
		in[id] = true
	}

	found := map[string]Edge{}
	keep := func(rels []graph.Relation) {
		for _, r := range rels {
			if r.FromID != r.ToID && in[r.FromID] && in[r.ToID] {
				found[r.ID] = edgeOf(r)
			}
		}
	}
	read := func(ids []string, dir string) (map[string]bool, error) {
		edges, more, err := e.edgesOfMany(ctx, ids, dir)
		for _, rels := range edges {
			keep(rels)
		}
		return more, err
	}
	for dir, other := range map[string]string{"out": "in", "in": "out"} {
		hubs, err := read(fresh, dir)
		if err != nil {
			return nil, err
		}
		if len(hubs) == 0 {
			continue
		}
		// a hub has more relations than are read: those to what is drawn are
		// found from the other end, unless that is a hub too
		hubs2, err := read(drawn, other)
		if err != nil {
			return nil, err
		}
		if len(hubs2) == 0 {
			continue
		}
		if l, ok := e.Graph.(graph.LabeledEdgeReader); ok {
			for id := range hubs {
				rels, _, err := l.EdgesPerLabel(ctx, id, dir, nil, time.Time{}, graph.MaxEdgeRead)
				if err != nil {
					return nil, err
				}
				keep(rels)
			}
		}
	}

	out := make([]Edge, 0, len(found))
	for _, edge := range found {
		out = append(out, edge)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// edgesOfMany reads the relationships of many assets in a direction, up to
// graph.MaxEdgeRead for each, in one read where the database allows. more
// names the assets that have more.
func (e Explorer) edgesOfMany(ctx context.Context, ids []string, dir string) (map[string][]graph.Relation,
	map[string]bool, error) {
	if m, ok := e.Graph.(graph.MultiEdgeReader); ok {
		return m.EdgesForAssets(ctx, ids, dir, "", time.Time{}, graph.MaxEdgeRead)
	}
	out, more := map[string][]graph.Relation{}, map[string]bool{}
	for _, id := range ids {
		rels, m, err := e.relationsOf(ctx, id, dir, graph.MaxEdgeRead)
		if err != nil {
			return nil, nil, err
		}
		out[id] = rels
		if m {
			more[id] = true
		}
	}
	return out, more, nil
}
