// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scope

import (
	"context"
	"fmt"
	"strconv"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
)

// roundBatch is the most assets one read of a round names (asset-db's
// MaxEntitiesByIds).
const roundBatch = 1000

// stepReadMin is the fewest reads a level needs for one step read to replace
// them. A step read costs about as much as a dozen reads of one asset's
// relations (6.2 ms against 0.47 ms on PostgreSQL in live runs, 2026-11-30),
// so a smaller level, such as one asset's standing, reads asset by asset.
const stepReadMin = 13

// entityBatchReader and edgeBatchReader are the batch reads of the SQL and
// Neo4j repositories. Without them a round reads asset by asset.
type entityBatchReader interface {
	FindEntitiesByIds(ctx context.Context, ids []string) ([]*dbt.Entity, error)
}

type edgeBatchReader interface {
	ReadEdgesForEntities(ctx context.Context, ids []string, direction string, since time.Time, perEntity int,
		labels ...string) (map[string][]*dbt.Edge, []string, error)
}

// standingNode is an asset a standing walk reached, for the root at index
// root, depth steps up, by rule (nil for the root). own is what it stands as
// by itself, and final whether that settles it, so its own rules are not
// followed. idx is its place in the walk's nodes and parent that of the node
// it was reached from (-1 for the root).
type standingNode struct {
	root   int
	idx    int
	parent int
	ent    *dbt.Entity
	depth  int
	rule   *semantics.StandingRule
	own    et.Standing
	final  bool
}

// walkNodes are the nodes a walk reached. best is what each stands as with
// what was found above it, partial whether some of that was not read, and
// through whether its reaching rule's aliases were read, which makes its
// standing that rule's, not its own.
type walkNodes struct {
	list    []standingNode
	best    []et.Standing
	partial []bool
	through []bool
}

// add records a node and returns it with its index set.
func (w *walkNodes) add(nd standingNode) standingNode {
	nd.idx = len(w.list)
	w.list = append(w.list, nd)
	w.best = append(w.best, nd.own)
	w.partial = append(w.partial, false)
	w.through = append(w.through, false)
	return nd
}

// settle passes each node's standing, and whether it is partial, to the node
// it was reached from. A node is always added after its parent.
func (w *walkNodes) settle() {
	for i := len(w.list) - 1; i >= 0; i-- {
		if p := w.list[i].parent; p >= 0 {
			w.best[p] = betterStanding(w.best[p], w.best[i])
			w.partial[p] = w.partial[p] || w.partial[i]
		}
	}
}

// cacheable reports whether node i's standing is its own and complete, so a
// later walk that reaches the asset can stop there: an asset between a root
// and what it hangs off, judged by its own rules, with everything above it
// read, or found in scope.
func (w *walkNodes) cacheable(i int) bool {
	nd := w.list[i]
	if nd.parent < 0 || nd.final || w.through[i] {
		return false
	}
	return w.best[i] == et.InScope || !w.partial[i]
}

// parentRead asks for the assets of the types joined to a node's asset by
// relations with the labels: those relating to it, or with outgoing, those
// it relates to. Each one found is reached by rule.
type parentRead struct {
	node     standingNode
	labels   []string
	types    []string
	outgoing bool
	rule     *semantics.StandingRule
}

// walkStandings returns each asset's standing (StandingOf). The walk up the
// assets they hang off goes one level at a time for all of them together:
// a level reads the relations its assets are followed along, and the assets
// at their other ends in one batch read. A root's walk ends when it is found
// in scope or after the rules' max_depth steps. What a complete walk found
// for the assets between a root and its parents is kept too, as the
// recursive walk before it kept it, so assets that share a parent don't read
// it again.
func (s *Scope) walkStandings(ctx context.Context, ents []*dbt.Entity) []et.Standing {
	rules := semantics.Standing()
	version := s.standingVersion()
	best := make([]et.Standing, len(ents))
	done := make([]bool, len(ents))
	walked := make([]bool, len(ents))

	var w walkNodes
	var frontier []standingNode
	for i, e := range ents {
		if e == nil || e.Asset == nil {
			done[i] = true
			continue
		}
		own, final := s.direct(e, rules, version)
		best[i], done[i] = own, final
		if !final {
			walked[i] = true
			frontier = append(frontier, w.add(standingNode{root: i, parent: -1, ent: e, own: own}))
		}
	}
	if s.Session == nil || s.Session.DB() == nil {
		frontier = nil
	}

	complete := true
	visited := map[string]bool{}
	for len(frontier) > 0 {
		reads := parentReads(frontier, rules, done, &w)
		if len(reads) == 0 {
			break
		}
		qctx, cancel := context.WithTimeout(ctx, standingQueryTimeout)
		found, err := s.readParents(qctx, reads)
		cancel()
		if err != nil {
			complete = false
			break
		}

		var next []standingNode
		for i, rd := range reads {
			r := rd.node.root
			for _, p := range found[i] {
				key := strconv.Itoa(r) + "|" + p.ID + "|" + fmt.Sprintf("%p", rd.rule)
				if done[r] || visited[key] {
					// not followed here, so what is above it isn't counted for this node
					w.partial[rd.node.idx] = true
					continue
				}
				visited[key] = true

				own, final := s.direct(p, rules, version)
				nd := w.add(standingNode{root: r, parent: rd.node.idx, ent: p, depth: rd.node.depth + 1,
					rule: rd.rule, own: own, final: final})
				if best[r] = betterStanding(best[r], own); best[r] == et.InScope {
					done[r] = true
					continue
				}
				next = append(next, nd)
			}
		}
		frontier = next
	}
	w.settle()

	s.st.Lock()
	defer s.st.Unlock()
	if s.st.of == nil {
		s.st.of = map[string]standingEntry{}
	}
	for i, e := range ents {
		// a walk cut short is judged again next time, unless it found the root in scope
		if walked[i] && (complete || best[i] == et.InScope) {
			s.st.of[e.ID] = standingEntry{version: version, standing: best[i]}
		}
	}
	for i, nd := range w.list {
		if (complete || w.best[i] == et.InScope) && w.cacheable(i) {
			s.st.of[nd.ent.ID] = standingEntry{version: version, standing: w.best[i]}
		}
	}
	return best
}

// direct is what an asset stands as without a walk: matching or an admission
// decision about it, NotGoverned for one the scope cannot judge and no rule
// governs, or what an earlier walk found while the scope is unchanged. final
// is false when only a walk can tell.
func (s *Scope) direct(e *dbt.Entity, rules semantics.StandingRules, version uint64) (et.Standing, bool) {
	st := s.Standing(e.Asset)
	if st != et.Unconsidered || len(rules.Inherit[string(e.Asset.AssetType())]) == 0 {
		if st == et.Unconsidered && !scopeable(e.Asset) {
			return et.NotGoverned, true
		}
		return st, true
	}

	s.st.Lock()
	defer s.st.Unlock()
	if c, ok := s.st.of[e.ID]; ok && c.version == version {
		return c.standing, true
	}
	return et.Unconsidered, false
}

// parentReads are the reads a level needs: for an asset only a walk can
// judge, the relations its type's rules follow; for one reached by a rule
// with through relations and not in the footprint by itself, its aliases.
// Nothing is read past max_depth or for a root already settled; a node with
// reads left undone that way is marked partial in w.
func parentReads(frontier []standingNode, rules semantics.StandingRules, done []bool, w *walkNodes) []parentRead {
	var out []parentRead
	for _, nd := range frontier {
		aliases := nd.rule != nil && len(nd.rule.Through) > 0 && !InFootprint(nd.own)
		if done[nd.root] || nd.depth >= rules.MaxDepth {
			if !nd.final || aliases {
				w.partial[nd.idx] = true
			}
			continue
		}
		if aliases {
			w.through[nd.idx] = true
		}
		if !nd.final {
			inherit := rules.Inherit[string(nd.ent.Asset.AssetType())]
			for j := range inherit {
				rule := &inherit[j]
				out = append(out, parentRead{node: nd, labels: rule.Labels, types: rule.From,
					outgoing: rule.Outgoing, rule: rule})
			}
		}
		if aliases {
			out = append(out, parentRead{node: nd, labels: nd.rule.Through, types: nd.rule.From, rule: nd.rule})
		}
	}
	return out
}
