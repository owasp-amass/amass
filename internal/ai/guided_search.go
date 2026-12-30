// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ai

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
)

// GuidedSearchRequest extends bounded graph search with ranked relation hints
// and multiple independent simple paths to the same destination asset.
type GuidedSearchRequest struct {
	graph.PathSearchRequest
	PreferredLabels  []string
	MaxPathsPerAsset int
	MaxExpansions    int
	Relationships    []GoalRelation
	PathRule         string
}

type GuidedFrontier struct {
	AssetID         string   `json:"asset_id"`
	AssetType       string   `json:"asset_type"`
	Depth           int      `json:"depth"`
	PathID          string   `json:"path_id"`
	AvailableLabels []string `json:"available_labels"`
}

type guidedPath struct {
	match graph.PlanMatch
}

type guidedEdgeBatch struct {
	edges []graph.Relation
	more  bool
}

// GuidedExplorer supports incremental, schema-validated expansion. Each
// frontier entry represents a distinct simple path, not a globally visited
// node. This preserves alternative routes while prohibiting cycles within
// a path. No path or model hint can bypass resource budgets.
type GuidedExplorer struct {
	graph         graph.Graph
	bounded       graph.BoundedGraph
	limits        graph.Limits
	req           GuidedSearchRequest
	catalog       map[string]bool
	out           graph.PathSearchResult
	frontier      []guidedPath
	assets        map[string]graph.Asset
	edgeCache     map[string]guidedEdgeBatch
	seenEdge      map[string]bool
	seenPath      map[string]bool
	perAsset      map[string]int
	targets       map[string]bool
	knownTypes    map[string]bool
	labels        map[string]bool
	typeDistances map[string]int
	preferred     []string
	preferAssets  map[string]bool
	preferPaths   map[string]bool
	expanded      int
	matches       int
	alternates    int
	since         time.Time
	finished      bool
}

func NewGuidedExplorer(ctx context.Context, g graph.Graph, catalog graph.SchemaCatalog, limits graph.Limits, req GuidedSearchRequest) (*GuidedExplorer, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	if g == nil || catalog == nil {
		return nil, errors.New("graph and OAM schema catalog required")
	}

	bounded, ok := g.(graph.BoundedGraph)
	if !ok {
		return nil, errors.New("graph repository lacks bounded edge queries")
	}
	if req.StartID == "" {
		return nil, errors.New("start_id required")
	}
	if req.Direction == "" {
		req.Direction = "both"
	}
	if req.Direction != "in" && req.Direction != "out" && req.Direction != "both" {
		return nil, errors.New("invalid graph direction")
	}
	if req.MaxDepth == 0 {
		req.MaxDepth = limits.MaxDepth
	}
	if req.MaxDepth < 1 || req.MaxDepth > limits.MaxDepth {
		return nil, errors.New("max_depth exceeds policy")
	}
	if req.MaxMatches == 0 {
		req.MaxMatches = min(20, limits.MaxFind)
	}
	if req.MaxMatches < 1 || req.MaxMatches > limits.MaxFind {
		return nil, errors.New("max_matches exceeds policy")
	}
	if req.MaxPathsPerAsset == 0 {
		req.MaxPathsPerAsset = 3
	}
	if req.MaxPathsPerAsset < 1 || req.MaxPathsPerAsset > 8 {
		return nil, errors.New("max_paths_per_asset must be 1..8")
	}
	if req.MaxExpansions == 0 {
		req.MaxExpansions = min(200, limits.MaxNodes*req.MaxPathsPerAsset)
	}
	if req.MaxExpansions < 1 || req.MaxExpansions > min(400, limits.MaxNodes*8) {
		return nil, errors.New("max_expansions exceeds policy")
	}

	since, err := graph.DateSince(req.Since)
	if err != nil {
		return nil, err
	}

	root, err := g.GetAsset(ctx, req.StartID)
	if err != nil {
		return nil, err
	}

	s := &GuidedExplorer{
		graph: g, bounded: bounded, limits: limits, req: req, since: since,
		catalog: map[string]bool{}, targets: map[string]bool{}, labels: map[string]bool{},
		knownTypes: map[string]bool{}, typeDistances: map[string]int{},
		assets: map[string]graph.Asset{root.ID: root}, edgeCache: map[string]guidedEdgeBatch{},
		seenEdge: map[string]bool{}, seenPath: map[string]bool{},
		perAsset: map[string]int{root.ID: 1}, preferAssets: map[string]bool{}, preferPaths: map[string]bool{},
		out: graph.PathSearchResult{Root: root, Matches: []graph.PlanMatch{}, Mode: "guided"},
	}
	for _, t := range catalog.Relations() {
		s.catalog[t.SourceType+"\x00"+t.Label+"\x00"+t.RelationType+"\x00"+t.DestinationType] = true
		s.knownTypes[t.SourceType] = true
		s.knownTypes[t.DestinationType] = true
		s.labels[t.Label] = true
	}
	if selectors, ok := catalog.(graph.AssetSearchCatalog); ok {
		for _, item := range selectors.SearchFields() {
			s.knownTypes[item.Type] = true
		}
	}
	if !s.knownTypes[root.Type] {
		return nil, fmt.Errorf("unregistered OAM root type %q", root.Type)
	}
	if len(req.TargetTypes) > 100 {
		return nil, errors.New("too many target types")
	}
	for _, t := range req.TargetTypes {
		if !s.knownTypes[t] {
			return nil, fmt.Errorf("unregistered target OAM type %q", t)
		}

		s.targets[t] = true
	}
	if err := validGoalRelations(req.Relationships, req.PathRule, catalog.Relations()); err != nil {
		return nil, err
	}
	if err := s.Focus(req.PreferredLabels, nil); err != nil {
		return nil, err
	}
	// Precompute an undirected type-distance heuristic. A type absent from
	// the shortest schema route is not excluded: actual edges remain decisive.
	for t := range s.targets {
		s.typeDistances[t] = 0
	}
	for changed := true; changed; {
		changed = false
		for _, rel := range catalog.Relations() {
			for _, pair := range [][2]string{
				{rel.SourceType, rel.DestinationType},
				{rel.DestinationType, rel.SourceType},
			} {
				if distance, ok := s.typeDistances[pair[1]]; ok {
					if prior, ok := s.typeDistances[pair[0]]; !ok || distance+1 < prior {
						s.typeDistances[pair[0]] = distance + 1
						changed = true
					}
				}
			}
		}
	}

	initial := graph.PlanMatch{Nodes: []graph.Asset{root}, Edges: []graph.Relation{}}
	initial.PathID = graph.WitnessPathID(initial)
	s.frontier = []guidedPath{{match: initial}}
	s.seenPath[initial.PathID] = true
	return s, nil
}

// Focus updates priorities only. It never narrows the taxonomy, omits a
// branch, or grants permission to collect data from the Internet.
func (s *GuidedExplorer) Focus(labels []string, assetIDs []string) error {
	return s.FocusAll(labels, assetIDs, nil)
}

// FocusPaths retains existing label/asset priorities while switching to a
// specified set of exact, already-witnessed frontier paths.
func (s *GuidedExplorer) FocusPaths(ids []string) error {
	assets := make([]string, 0, len(s.preferAssets))
	for id := range s.preferAssets {
		assets = append(assets, id)
	}

	return s.FocusAll(s.preferred, assets, ids)
}

// FocusAll validates the entire recommendation before applying any change.
// Invalid model advice therefore cannot partially alter frontier ranking.
func (s *GuidedExplorer) FocusAll(labels, assetIDs, pathIDs []string) error {
	for _, label := range labels {
		if !s.labels[label] {
			return fmt.Errorf("unknown OAM relationship label %q", label)
		}
	}

	pendingAssets := map[string]bool{}
	pendingPaths := map[string]bool{}
	for _, entry := range s.frontier {
		pendingAssets[entry.match.Nodes[len(entry.match.Nodes)-1].ID] = true
		pendingPaths[entry.match.PathID] = true
	}
	for _, id := range assetIDs {
		if !pendingAssets[id] {
			return fmt.Errorf("priority asset %q not in current frontier", id)
		}
	}
	for _, id := range pathIDs {
		if !pendingPaths[id] {
			return fmt.Errorf("priority path %q not in current frontier", id)
		}
	}

	s.preferred = append([]string(nil), labels...)
	s.preferAssets = map[string]bool{}
	for _, id := range assetIDs {
		s.preferAssets[id] = true
	}

	s.preferPaths = map[string]bool{}
	for _, id := range pathIDs {
		s.preferPaths[id] = true
	}

	return nil
}

func (s *GuidedExplorer) priority(path guidedPath) int {
	score := 0
	last := path.match.Nodes[len(path.match.Nodes)-1]
	if d, ok := s.typeDistances[last.Type]; ok {
		score += 40 - 4*d
	}
	for _, edge := range path.match.Edges {
		for i, label := range s.preferred {
			if edge.Label == label {
				score += 15 - min(10, i*2)
				break
			}
		}
	}
	if s.preferAssets[last.ID] {
		score += 80
	}
	if s.preferPaths[path.match.PathID] {
		score += 120
	}

	score -= len(path.match.Edges) * 3
	return score
}

func (s *GuidedExplorer) Pending(limit int) []GuidedFrontier {
	if limit <= 0 {
		return nil
	}

	ordered := append([]guidedPath(nil), s.frontier...)
	sort.SliceStable(ordered, func(i, j int) bool {
		a, b := s.priority(ordered[i]), s.priority(ordered[j])
		if a != b {
			return a > b
		}

		return ordered[i].match.PathID < ordered[j].match.PathID
	})
	out := make([]GuidedFrontier, 0, min(limit, len(ordered)))
	for _, entry := range ordered {
		if len(out) >= limit {
			break
		}

		node := entry.match.Nodes[len(entry.match.Nodes)-1]
		var labels []string
		if edges, ok := s.edgeCache[node.ID]; ok {
			seen := map[string]bool{}
			for _, e := range edges.edges {
				seen[e.Label] = true
			}
			for label := range seen {
				labels = append(labels, label)
			}

			sort.Strings(labels)
		}

		out = append(out,
			GuidedFrontier{
				AssetID:         node.ID,
				AssetType:       node.Type,
				Depth:           len(entry.match.Edges),
				PathID:          entry.match.PathID,
				AvailableLabels: labels,
			})
	}

	return out
}

func (s *GuidedExplorer) end(reason string) {
	s.out.Truncated = true
	if s.out.Reason == "" {
		s.out.Reason = reason
	}

	s.finished = true
}

func containsPathAsset(p graph.PlanMatch, id string) bool {
	for _, n := range p.Nodes {
		if n.ID == id {
			return true
		}
	}

	return false
}
