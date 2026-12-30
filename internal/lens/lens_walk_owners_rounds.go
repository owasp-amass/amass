// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"sort"

	"github.com/owasp-amass/amass/v6/internal/graph"
)

// rankOwner ranks an asset for an owner search's frontier.
func (w *lensWalker) rankOwner(a graph.Asset, depth int) ownerItem {
	d, ok := w.ownerDist[a.Type]
	if !ok {
		d = len(w.ownerDist)
	}

	return ownerItem{asset: a, depth: depth, dist: d}
}

// ownerRound takes the search's next round from its frontier, all items
// with the least depth plus distance, closest to an Organization first,
// and returns the assets in it to expand. An Organization in the round is
// recorded and not expanded; an asset in owned ends the search with own
// set. The search is done when no round ranks as well as the closest
// Organization found.
func (w *lensWalker) ownerRound(s *ownerSearch, owned map[string]graph.Asset) []graph.Asset {
	score := -1
	for _, it := range s.frontier {
		if v := it.depth + it.dist; score < 0 || v < score {
			score = v
		}
	}
	if score < 0 || (s.best >= 0 && score > s.best) {
		s.done = true
		return nil
	}

	var round, rest []ownerItem
	for _, it := range s.frontier {
		if it.depth+it.dist == score {
			round = append(round, it)
		} else {
			rest = append(rest, it)
		}
	}
	s.frontier = rest
	sort.SliceStable(round, func(i, j int) bool {
		a, b := round[i], round[j]
		if a.dist != b.dist {
			return a.dist < b.dist
		}
		if la, lb := graph.AssetLabel(a.asset), graph.AssetLabel(b.asset); la != lb {
			return la < lb
		}
		return a.asset.ID < b.asset.ID
	})

	var expand []graph.Asset
	for _, it := range round {
		s.pops++
		s.c.visited = append(s.c.visited, it.asset)
		if _, mine := owned[it.asset.ID]; mine && it.asset.ID != s.start.ID {
			s.c.own, s.done = true, true
			return nil
		}
		if it.asset.Type == "Organization" {
			s.c.orgs = append(s.c.orgs, it.asset)
			s.best = score
			continue
		}

		expand = append(expand, it.asset)
	}

	return expand
}

// ownerStepList are the steps an owner search moves along (ownerPass),
// compiled from the catalog: never into a Person, and only into types an
// Organization can be reached from (ownerDist).
func (w *lensWalker) ownerStepList() ([]graph.Step, graph.StepSet) {
	if w.ownerStepSet != nil {
		return w.ownerStepsCache, w.ownerStepSet
	}

	leads := func(t string) bool {
		_, ok := w.ownerDist[t]
		return ok && t != "Person"
	}
	out := []graph.Step{}
	for _, r := range w.relations {
		m, ok := w.meaning(r.SourceType, r.Label, r.RelationType, r.DestinationType)
		if !ok {
			continue
		}
		if leads(r.DestinationType) && ownerPass(step{forward: true, attr: m.Attribution, purpose: m.Purpose}) {
			out = append(out, graph.Step{FromType: r.SourceType, Label: r.Label, RelationType: r.RelationType,
				ToType: r.DestinationType, Forward: true})
		}
		if leads(r.SourceType) && ownerPass(step{forward: false, attr: m.Attribution, purpose: m.Purpose}) {
			out = append(out, graph.Step{FromType: r.SourceType, Label: r.Label, RelationType: r.RelationType,
				ToType: r.DestinationType})
		}
	}

	w.ownerStepsCache, w.ownerStepSet = out, graph.NewStepSet(out)
	return w.ownerStepsCache, w.ownerStepSet
}

// ownerNext returns, for each of ids, the steps an owner search moves along
// from it, in a stable order and never across a shared platform's host. The
// edges of assets not read before are read in one step read, so only those
// edges are read, and kept for later searches. ok is false when the run is
// out of reads.
func (w *lensWalker) ownerNext(ids []string) (map[string][]step, bool, error) {
	steps, set := w.ownerStepList()
	var need []string
	want := map[string]bool{}
	for _, id := range ids {
		if _, read := w.ownerEdges[id]; !read && !want[id] {
			want[id] = true
			need = append(need, id)
		}
	}
	if len(need) > 0 {
		if w.outOfReads() {
			w.truncate("database read limit")
			return nil, false, nil
		}

		w.report.Reads++
		edges, err := graph.StepsFrom(w.ctx, w.graph, need, steps)
		if err != nil {
			return nil, false, err
		}
		if err := w.readAssets(edges); err != nil {
			return nil, false, err
		}
		if w.ownerEdges == nil {
			w.ownerEdges = map[string][]graph.Relation{}
		}
		for _, id := range need {
			w.ownerEdges[id] = nil
		}
		for _, e := range edges {
			if want[e.FromID] {
				w.ownerEdges[e.FromID] = append(w.ownerEdges[e.FromID], e)
			}
			if want[e.ToID] && e.ToID != e.FromID {
				w.ownerEdges[e.ToID] = append(w.ownerEdges[e.ToID], e)
			}
		}
	}

	out := make(map[string][]step, len(ids))
	for _, id := range ids {
		cur := w.assets[id]
		var found []step
		for _, e := range w.ownerEdges[id] {
			forward := e.FromID == id
			otherID := e.ToID
			if !forward {
				otherID = e.FromID
			}
			if otherID == "" || otherID == id {
				continue
			}

			other := w.assets[otherID]
			from, to := cur, other
			if !forward {
				from, to = other, cur
			}
			if s := (step{edge: e, other: other, forward: forward}); set.Follows(e, from.Type, to.Type, forward) &&
				!platformStep(cur, s) {
				found = append(found, s)
			}
		}
		sort.SliceStable(found, func(i, j int) bool {
			a, b := found[i].other, found[j].other
			if a.Type != b.Type {
				return a.Type < b.Type
			}
			if la, lb := graph.AssetLabel(a), graph.AssetLabel(b); la != lb {
				return la < lb
			}
			return a.ID < b.ID
		})
		out[id] = found
	}

	return out, true, nil
}
