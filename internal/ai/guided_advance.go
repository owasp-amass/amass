// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ai

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// Advance expands at most batch paths, or all currently pending paths when
// batch <= 0. Result.Exhausted is only true after the bounded frontier drains.
func (s *GuidedExplorer) Advance(ctx context.Context, batch int) (bool, error) {
	if s.finished {
		return true, nil
	}

	count := 0
	for len(s.frontier) > 0 && (batch <= 0 || count < batch) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if s.expanded >= s.req.MaxExpansions {
			s.end("path expansion limit")
			break
		}

		sort.SliceStable(s.frontier, func(i, j int) bool {
			a, b := s.priority(s.frontier[i]), s.priority(s.frontier[j])
			if a != b {
				return a > b
			}

			return s.frontier[i].match.PathID < s.frontier[j].match.PathID
		})
		current := s.frontier[0]
		s.frontier = s.frontier[1:]
		count++
		s.expanded++
		if len(current.match.Edges) >= s.req.MaxDepth {
			continue
		}

		node := current.match.Nodes[len(current.match.Nodes)-1]
		batchEdges, ok := s.edgeCache[node.ID]
		if !ok {
			edges, more, err := s.bounded.EdgesLimited(ctx, node.ID, s.req.Direction, "", s.since, s.limits.MaxPerNode)
			if err != nil {
				return false, err
			}
			if len(edges) > s.limits.MaxPerNode {
				return false, errors.New("bounded repository exceeded per-node edge policy")
			}

			sort.SliceStable(edges, func(i, j int) bool { return edges[i].ID < edges[j].ID })
			batchEdges = guidedEdgeBatch{edges: edges, more: more}
			s.edgeCache[node.ID] = batchEdges
			if more {
				s.out.Truncated = true
				if s.out.Reason == "" {
					s.out.Reason = "per-node edge limit"
				}
			}
		}

		read, err := graph.FarAssets(ctx, s.graph, node.ID, batchEdges.edges,
			func(id string) bool { _, ok := s.assets[id]; return ok })
		if err != nil {
			return false, err
		}
		for _, e := range batchEdges.edges {
			if err := ctx.Err(); err != nil {
				return false, err
			}

			nextID := ""
			switch {
			case e.FromID == node.ID && s.req.Direction != "in":
				nextID = e.ToID
			case e.ToID == node.ID && s.req.Direction != "out":
				nextID = e.FromID
			default:
				return false, fmt.Errorf("edge %q not incident in requested direction", e.ID)
			}
			if !s.seenEdge[e.ID] {
				if len(s.seenEdge) >= s.limits.MaxEdges {
					s.end("edge limit")
					return true, nil
				}

				s.seenEdge[e.ID] = true
			}
			if containsPathAsset(current.match, nextID) {
				continue
			}

			next, ok := s.assets[nextID]
			if !ok {
				if len(s.assets) >= s.limits.MaxNodes {
					s.end("node limit")
					return true, nil
				}

				var err error
				next, err = graph.AssetFrom(ctx, s.graph, read, nextID)
				if err != nil {
					return false, err
				}

				s.assets[nextID] = next
			}

			source, dest := node.Type, next.Type
			if e.FromID == nextID {
				source, dest = dest, source
			}
			if !s.catalog[source+"\x00"+e.Label+"\x00"+e.Type+"\x00"+dest] {
				s.out.SchemaRejected++
				continue
			}
			if s.perAsset[nextID] >= s.req.MaxPathsPerAsset {
				s.out.AlternativePathsSkipped++
				continue
			}

			path := graph.PlanMatch{
				Nodes: append(append([]graph.Asset(nil), current.match.Nodes...), next),
				Edges: append(append([]graph.Relation(nil), current.match.Edges...), e),
			}
			path.PathID = graph.WitnessPathID(path)
			if s.seenPath[path.PathID] {
				continue
			}

			s.seenPath[path.PathID] = true
			s.perAsset[nextID]++
			s.frontier = append(s.frontier, guidedPath{match: path})
			if (len(s.targets) == 0 || s.targets[next.Type]) && pathSatisfiesGoal(path, s.req.Relationships,
				s.req.PathRule) {
				s.out.Matches = append(s.out.Matches, path)
				s.matches++
				if s.perAsset[nextID] > 1 {
					s.alternates++
				}
				if len(s.out.Matches) >= s.req.MaxMatches {
					s.end("match limit")
					return true, nil
				}
			}
		}
	}
	if len(s.frontier) == 0 {
		s.finished = true
	}

	return s.finished, nil
}

func (s *GuidedExplorer) Result() graph.PathSearchResult {
	out := s.out
	out.VisitedNodes = len(s.assets)
	out.VisitedEdges = len(s.seenEdge)
	out.ExpandedPaths = s.expanded
	out.AlternativeMatches = s.alternates
	if s.out.SchemaRejected > 0 && !out.Truncated {
		out.Truncated = true
		out.Reason = "stored edge absent from OAM taxonomy"
	}
	if s.out.AlternativePathsSkipped > 0 && !out.Truncated {
		out.Truncated = true
		out.Reason = "per-asset alternative path limit"
	}
	if s.finished && len(s.frontier) == 0 && !out.Truncated {
		out.Exhausted = true
	}

	return out
}
