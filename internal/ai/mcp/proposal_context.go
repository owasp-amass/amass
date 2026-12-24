// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/owasp-amass/amass/v5/internal/graph"
	lenscli "github.com/owasp-amass/amass/v5/internal/lens/cli"
)

// The detail of a proposal describes each asset it is about with at most
// contextEdges of its relationships in each direction and the sources that
// recorded it, so the approval stays readable.
const (
	contextEdges   = 8
	contextSources = 50
	// contextLabel is the most of one asset's label the detail gives:
	// labels are collected text.
	contextLabel = 200
)

// assetContext describes stored assets for the person deciding a proposal:
// the asset, what the database relates it to in each direction, and the
// sources that recorded it.
func assetContext(ctx context.Context, g graph.Graph) lenscli.AssetContext {
	if g == nil {
		return nil
	}

	labels := map[string]string{}
	label := func(id string) string {
		if l, ok := labels[id]; ok {
			return l
		}
		l := "[" + id + "]"
		if a, err := g.GetAsset(ctx, id); err == nil {
			l = fmt.Sprintf("%s %s [%s]", a.Type, clipLabel(graph.AssetLabel(a)), id)
		}
		labels[id] = l
		return l
	}

	return func(id string) []string {
		if _, err := g.GetAsset(ctx, id); err != nil {
			return nil
		}
		lines := []string{label(id)}

		for _, dir := range []string{"out", "in"} {
			edges, more := contextEdgesOf(ctx, g, id, dir)
			for _, e := range edges {
				if dir == "out" {
					lines = append(lines, fmt.Sprintf("--%s--> %s", e.Label, label(e.ToID)))
				} else {
					lines = append(lines, fmt.Sprintf("<--%s-- %s", e.Label, label(e.FromID)))
				}
			}
			if more {
				lines = append(lines, fmt.Sprintf("(more relationships %s not shown)",
					map[string]string{"out": "from it", "in": "to it"}[dir]))
			}
		}

		if ev, err := g.Evidence(ctx, id, contextSources); err == nil {
			var sources []string
			for _, e := range ev {
				s := e.Collector
				if s == "" {
					s = e.SourceID
				}
				if s != "" && !slices.Contains(sources, s) {
					sources = append(sources, s)
				}
			}
			if len(sources) > 0 {
				lines = append(lines, "recorded by: "+strings.Join(sources, ", "))
			}
		}
		return lines
	}
}

// contextEdgesOf reads at most contextEdges of an asset's relationships in
// one direction, and whether there are more.
func contextEdgesOf(ctx context.Context, g graph.Graph, id, dir string) ([]graph.Relation, bool) {
	return edgesUpTo(ctx, g, id, dir, contextEdges)
}

// edgesUpTo reads at most limit of an asset's relationships in one
// direction, and whether there are more.
func edgesUpTo(ctx context.Context, g graph.Graph, id, dir string, limit int) ([]graph.Relation, bool) {
	if b, ok := g.(graph.BoundedGraph); ok {
		edges, more, err := b.EdgesLimited(ctx, id, dir, "", time.Time{}, limit)
		if err != nil {
			return nil, false
		}
		return edges, more
	}

	edges, err := g.Edges(ctx, id, dir, "", time.Time{})
	if err != nil {
		return nil, false
	}
	if len(edges) > limit {
		return edges[:limit], true
	}
	return edges, false
}

// clipLabel cuts a collected label to contextLabel bytes, at a character
// boundary.
func clipLabel(s string) string {
	if len(s) <= contextLabel {
		return s
	}
	cut := contextLabel
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
