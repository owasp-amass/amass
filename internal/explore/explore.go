// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package explore answers the graph explorer's requests. The explorer
// never draws the whole graph: it shows a window of it, and moves the window
// as the user travels, so each request reads a bounded part of the
// database: the counts of everything, one asset's neighbours a page at a
// time, one asset's details, the owners of the assets shown, and a search.
package explore

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
	oam "github.com/owasp-amass/open-asset-model"
)

// Explorer answers the explorer's requests from a graph.
type Explorer struct {
	Graph graph.Graph
	// Schema is the Open Asset Model's relationships, which name every
	// relation label and tell owners apart (lens.OwnersOf).
	Schema graph.SchemaCatalog
	// Screenshots returns the folder holding the images a browser took of
	// crawled pages (options.crowler.images), asked when an asset's details
	// are read; nil, or "" when none is named, and no asset's details then
	// name a screenshot.
	Screenshots func() string
}

// Bounds of the reads one request makes.
const (
	// MaxNeighborEdges is the most of one asset's relationships a neighbour
	// request reads; an asset with more is marked capped, and its other
	// relationships are not shown.
	MaxNeighborEdges = 5000
	// DefaultPage and MaxPage are a neighbour page's size.
	DefaultPage = 100
	MaxPage     = 500
	// MaxOwnerAssets is the most assets one owner request covers.
	MaxOwnerAssets = 200
	// MaxEvidence is the most evidence an asset's details give.
	MaxEvidence = 200
	// fallbackCountCap bounds the count of one type when the database
	// cannot count: the count is then "at least".
	fallbackCountCap = 1000
	// edgePage is one read of an asset's relationships.
	edgePage = 500
)

// Node is an asset as the explorer draws it.
type Node struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
	// CreatedAt and LastSeen are when the asset was first stored and last
	// seen, for the explorer's time view.
	CreatedAt time.Time `json:"created_at,omitzero"`
	LastSeen  time.Time `json:"last_seen,omitzero"`
}

// Edge is a relationship as the explorer draws it.
type Edge struct {
	ID     string `json:"id"`
	From   string `json:"from"`
	To     string `json:"to"`
	Label  string `json:"label"`
	Type   string `json:"type,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// NodeOf is an asset as the explorer draws it.
func NodeOf(a graph.Asset) Node {
	return Node{ID: a.ID, Type: a.Type, Label: graph.AssetLabel(a), CreatedAt: a.CreatedAt, LastSeen: a.LastSeen}
}

func edgeOf(r graph.Relation) Edge {
	return Edge{ID: r.ID, From: r.FromID, To: r.ToID, Label: r.Label, Type: r.Type, Detail: lens.RelationDetail(r)}
}

// TypeCount is how many assets of a type the database holds.
type TypeCount struct {
	Type  string `json:"type"`
	Count int64  `json:"count"`
}

// LabelCount is how many relations with a label the database holds.
type LabelCount struct {
	Label string `json:"label"`
	Count int64  `json:"count"`
}

// Summary is everything the database holds, counted: every Open Asset Model
// type and every relation label the model names, with none for those not
// stored yet.
type Summary struct {
	Assets    []TypeCount  `json:"assets"`
	Relations []LabelCount `json:"relations"`
	// TotalAssets and TotalRelations add the counts up.
	TotalAssets    int64 `json:"total_assets"`
	TotalRelations int64 `json:"total_relations"`
	// Exact is false when the database cannot count: an asset count is then
	// at least the count given, and the relations are not counted.
	Exact bool `json:"exact"`
}

// Summary counts everything the database holds.
func (e Explorer) Summary(ctx context.Context) (Summary, error) {
	if e.Graph == nil {
		return Summary{}, errors.New("no database is open")
	}

	s := Summary{Exact: true}
	var types, labels map[string]int64
	if c, ok := e.Graph.(graph.Counter); ok {
		var err error
		if types, err = c.CountAssetsByType(ctx); err == nil {
			labels, err = c.CountRelationsByLabel(ctx)
		}
		if err != nil && !errors.Is(err, graph.ErrUnsupported) {
			return Summary{}, err
		}
		if err != nil {
			types, labels = nil, nil
		}
	}
	if types == nil {
		s.Exact = false
		types = map[string]int64{}
		for _, t := range oam.AssetList {
			found, err := e.Graph.FindAssets(ctx, string(t), time.Time{}, fallbackCountCap)
			if err != nil {
				continue
			}
			types[string(t)] = int64(len(found))
		}
	}

	for _, t := range oam.AssetList {
		n := types[string(t)]
		s.Assets = append(s.Assets, TypeCount{Type: string(t), Count: n})
		s.TotalAssets += n
	}

	names := map[string]bool{}
	if e.Schema != nil {
		for _, r := range e.Schema.Relations() {
			names[strings.ToLower(r.Label)] = true
		}
	}
	for l := range labels {
		names[strings.ToLower(l)] = true
	}
	for l := range names {
		n := labels[l]
		s.Relations = append(s.Relations, LabelCount{Label: l, Count: n})
		s.TotalRelations += n
	}
	sort.Slice(s.Relations, func(i, j int) bool { return s.Relations[i].Label < s.Relations[j].Label })
	return s, nil
}

// Asset reads one asset.
func (e Explorer) Asset(ctx context.Context, id string) (graph.Asset, error) {
	if e.Graph == nil {
		return graph.Asset{}, errors.New("no database is open")
	}
	if strings.TrimSpace(id) == "" {
		return graph.Asset{}, errors.New("an asset ID is required")
	}
	return e.Graph.GetAsset(ctx, id)
}

// assets reads assets by ID, in one read where the database allows; an ID
// with no asset is absent.
func (e Explorer) assets(ctx context.Context, ids []string) map[string]graph.Asset {
	if b, ok := e.Graph.(graph.AssetBatchReader); ok {
		if got, err := b.GetAssets(ctx, ids); err == nil {
			return got
		}
	}
	out := make(map[string]graph.Asset, len(ids))
	for _, id := range ids {
		if a, err := e.Graph.GetAsset(ctx, id); err == nil {
			out[id] = a
		}
	}
	return out
}

// relationsOf reads at most MaxNeighborEdges of an asset's relationships in
// a direction ("in" or "out"), and whether it has more.
func (e Explorer) relationsOf(ctx context.Context, id, dir string, limit int) ([]graph.Relation, bool, error) {
	if p, ok := e.Graph.(graph.PagedGraph); ok {
		var out []graph.Relation
		cursor := ""
		for {
			edges, next, err := p.EdgesPage(ctx, id, dir, "", time.Time{}, cursor, min(edgePage, limit-len(out)))
			if err != nil {
				return nil, false, err
			}
			out = append(out, edges...)
			if next == "" {
				return out, false, nil
			}
			if len(out) >= limit {
				return out, true, nil
			}
			cursor = next
		}
	}

	edges, err := e.Graph.Edges(ctx, id, dir, "", time.Time{})
	if err != nil {
		return nil, false, err
	}
	if len(edges) > limit {
		return edges[:limit], true, nil
	}
	return edges, false, nil
}

// directions are the directions a neighbour request reads.
func directions(dir string) ([]string, error) {
	switch dir {
	case "", "both":
		return []string{"out", "in"}, nil
	case "out", "in":
		return []string{dir}, nil
	}
	return nil, errors.New(`direction is "out", "in" or "both"`)
}

// has reports whether list is empty (no filter) or holds v, compared
// without case.
func has(list []string, v string) bool {
	return len(list) == 0 || slices.ContainsFunc(list, func(s string) bool { return strings.EqualFold(s, v) })
}
