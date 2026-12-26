// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scope

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	"github.com/owasp-amass/asset-db/repository"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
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

// readParents returns, for each read, the assets of its types at the other
// end of the relations it follows.
func (s *Scope) readParents(ctx context.Context, reads []parentRead) ([][]*dbt.Entity, error) {
	ends, err := s.readEnds(ctx, reads)
	if err != nil {
		return nil, err
	}

	var ids []string
	seen := map[string]bool{}
	for _, list := range ends {
		for _, id := range list {
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	byID, err := s.entities(ctx, ids)
	if err != nil {
		return nil, err
	}

	out := make([][]*dbt.Entity, len(reads))
	for i, rd := range reads {
		for _, id := range ends[i] {
			if p := byID[id]; p != nil && slices.Contains(rd.types, string(p.Asset.AssetType())) {
				out[i] = append(out[i], p)
			}
		}
	}
	return out, nil
}

// readEnds returns, for each read, the IDs at the other end of the relations
// it follows: from one step read per batch of assets when the repository
// has batch reads and the level has stepReadMin reads, otherwise asset by
// asset.
func (s *Scope) readEnds(ctx context.Context, reads []parentRead) ([][]string, error) {
	db := s.Session.DB()
	steps := readSteps(reads)
	sr, ok := db.(repository.StepReader)
	br, bok := db.(edgeBatchReader)
	if !ok || !bok || len(reads) < stepReadMin || len(steps) == 0 || len(steps) > dbt.MaxSteps {
		return s.readEndsEach(ctx, reads)
	}

	var ids []string
	seen := map[string]bool{}
	for _, rd := range reads {
		if !seen[rd.node.ent.ID] {
			seen[rd.node.ent.ID] = true
			ids = append(ids, rd.node.ent.ID)
		}
	}
	out, in := map[string][]*dbt.Edge{}, map[string][]*dbt.Edge{}
	for start := 0; start < len(ids); start += roundBatch {
		edges, err := sr.ReadSteps(ctx, ids[start:min(start+roundBatch, len(ids))], steps, time.Time{})
		if err != nil {
			return nil, err
		}
		for _, e := range edges {
			if e.FromEntity != nil && seen[e.FromEntity.ID] {
				out[e.FromEntity.ID] = append(out[e.FromEntity.ID], e)
			}
			if e.ToEntity != nil && seen[e.ToEntity.ID] {
				in[e.ToEntity.ID] = append(in[e.ToEntity.ID], e)
			}
		}
	}

	if err := readPortEdges(ctx, br, reads, in); err != nil {
		return nil, err
	}

	ends := make([][]string, len(reads))
	for i, rd := range reads {
		edges := in[rd.node.ent.ID]
		if rd.outgoing {
			edges = out[rd.node.ent.ID]
		}
		for _, e := range edges {
			if !labeled(e, rd.labels) {
				continue
			}
			if rd.outgoing && e.ToEntity != nil {
				ends[i] = append(ends[i], e.ToEntity.ID)
			} else if !rd.outgoing && e.FromEntity != nil {
				ends[i] = append(ends[i], e.FromEntity.ID)
			}
		}
	}
	return ends, nil
}

// readPortEdges adds to in the incoming edges of the assets read for port
// relations. A step read misses those: it compares the name one is stored
// under, not portLabel. All of an asset's edges are read, of any name, up to
// connectedMaxEdges; what offers a service is among few.
func readPortEdges(ctx context.Context, br edgeBatchReader, reads []parentRead, in map[string][]*dbt.Edge) error {
	var ids []string
	seen := map[string]bool{}
	for _, rd := range reads {
		if id := rd.node.ent.ID; !rd.outgoing && slices.Contains(rd.labels, portLabel) && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}

	for chunk := range slices.Chunk(ids, roundBatch) {
		edges, _, err := br.ReadEdgesForEntities(ctx, chunk, "in", time.Time{}, connectedMaxEdges)
		if err != nil {
			return err
		}
		for id, found := range edges {
			in[id] = append(in[id], found...)
		}
	}
	return nil
}

// readEndsEach is readEnds for a repository without step reads, or a level
// too small for one.
func (s *Scope) readEndsEach(ctx context.Context, reads []parentRead) ([][]string, error) {
	db := s.Session.DB()
	ends := make([][]string, len(reads))
	for i, rd := range reads {
		// these reads answer an asset with no relations with an error
		var edges []*dbt.Edge
		if rd.outgoing {
			edges, _ = db.OutgoingEdges(ctx, rd.node.ent, time.Time{}, storedLabels(rd.labels)...)
		} else {
			edges, _ = db.IncomingEdges(ctx, rd.node.ent, time.Time{}, storedLabels(rd.labels)...)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		for _, e := range edges {
			if !labeled(e, rd.labels) {
				continue
			}
			if rd.outgoing {
				ends[i] = append(ends[i], e.ToEntity.ID)
			} else {
				ends[i] = append(ends[i], e.FromEntity.ID)
			}
		}
	}
	return ends, nil
}

// readSteps are the steps the reads follow, compiled from the OAM
// relationship catalog: each label between the read asset's type and each
// of the read's types, by every relation type the catalog allows.
func readSteps(reads []parentRead) []dbt.Step {
	var out []dbt.Step
	seen := map[dbt.Step]bool{}
	for _, rd := range reads {
		t := rd.node.ent.Asset.AssetType()
		for _, label := range rd.labels {
			for _, pt := range rd.types {
				p := oam.AssetType(pt)
				for _, rt := range oam.RelationList {
					step := dbt.Step{FromType: string(p), Label: label, RelationType: string(rt), ToType: string(t)}
					valid := oam.ValidRelationship(p, label, rt, t)
					if rd.outgoing {
						step = dbt.Step{FromType: string(t), Label: label, RelationType: string(rt),
							ToType: string(p), Forward: true}
						valid = oam.ValidRelationship(t, label, rt, p)
					}
					if valid && !seen[step] {
						seen[step] = true
						out = append(out, step)
					}
				}
			}
		}
	}
	return out
}

// portLabel is the label of every port relation in the OAM relationship
// catalog, which the rules use. One is stored under a name of its own, such as
// tcp_port_443.
const portLabel = "port"

// labeled reports whether the edge has one of the labels.
func labeled(e *dbt.Edge, labels []string) bool {
	if e.Relation == nil {
		return false
	}

	label := e.Relation.Label()
	if e.Relation.RelationType() == oam.PortRelation {
		label = portLabel
	}
	return slices.ContainsFunc(labels, func(l string) bool { return strings.EqualFold(label, l) })
}

// storedLabels are the labels to read edges by: the ones given, or none, which
// reads every edge, when port relations are among them.
func storedLabels(labels []string) []string {
	if slices.Contains(labels, portLabel) {
		return nil
	}
	return labels
}

// entities reads the assets with the IDs, by ID: in batches when the
// repository can, otherwise one at a time. An ID with no asset is left out.
func (s *Scope) entities(ctx context.Context, ids []string) (map[string]*dbt.Entity, error) {
	db := s.Session.DB()
	out := make(map[string]*dbt.Entity, len(ids))
	if br, ok := db.(entityBatchReader); ok {
		for start := 0; start < len(ids); start += roundBatch {
			ents, err := br.FindEntitiesByIds(ctx, ids[start:min(start+roundBatch, len(ids))])
			if err != nil {
				return nil, err
			}
			for _, e := range ents {
				if e != nil && e.Asset != nil {
					out[e.ID] = e
				}
			}
		}
		return out, nil
	}

	for _, id := range ids {
		if e, err := db.FindEntityById(ctx, id); err == nil && e != nil && e.Asset != nil {
			out[id] = e
		} else if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return out, nil
}

// neighbors returns the IDs, not yet visited, at the other end of up to
// connectedMaxEdges relations of each asset in each direction, marking them
// visited, until connectedMaxVisited assets are.
func (s *Scope) neighbors(ctx context.Context, frontier []*dbt.Entity, visited map[string]bool) ([]string, error) {
	byDir, err := s.edgesBoth(ctx, frontier)
	if err != nil {
		return nil, err
	}

	var out []string
	for _, cur := range frontier {
		for _, dir := range []string{"out", "in"} {
			edges := byDir[dir][cur.ID]
			for _, e := range edges[:min(len(edges), connectedMaxEdges)] {
				id := e.FromEntity.ID
				if dir == "out" {
					id = e.ToEntity.ID
				}
				if visited[id] || len(visited) >= connectedMaxVisited {
					continue
				}
				visited[id] = true
				out = append(out, id)
			}
		}
	}
	return out, nil
}

// edgesBoth reads up to connectedMaxEdges relations of each asset in each
// direction, newest first: in batches when the repository can, otherwise
// asset by asset.
func (s *Scope) edgesBoth(ctx context.Context, frontier []*dbt.Entity) (map[string]map[string][]*dbt.Edge, error) {
	db := s.Session.DB()
	out := map[string]map[string][]*dbt.Edge{"out": {}, "in": {}}
	if br, ok := db.(edgeBatchReader); ok {
		ids := make([]string, len(frontier))
		for i, e := range frontier {
			ids[i] = e.ID
		}
		for _, dir := range []string{"out", "in"} {
			for start := 0; start < len(ids); start += roundBatch {
				m, _, err := br.ReadEdgesForEntities(ctx, ids[start:min(start+roundBatch, len(ids))], dir,
					time.Time{}, connectedMaxEdges)
				if err != nil {
					return nil, err
				}
				for id, edges := range m {
					out[dir][id] = edges
				}
			}
		}
		return out, nil
	}

	for _, e := range frontier {
		// these reads answer an asset with no relations with an error
		o, _ := db.OutgoingEdges(ctx, e, time.Time{})
		in, _ := db.IncomingEdges(ctx, e, time.Time{})
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		out["out"][e.ID], out["in"][e.ID] = o, in
	}
	return out, nil
}
