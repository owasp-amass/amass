// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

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
)

// RelationCount is how many of an asset's relationships have a label in a
// direction.
type RelationCount struct {
	Label     string `json:"label"`
	Direction string `json:"direction"`
	Count     int    `json:"count"`
}

// AssetDetail is everything the database holds about one asset: its
// properties, the evidence for it (who recorded what, and when), its
// relationships counted by label, and who owns it.
type AssetDetail struct {
	Asset      Node            `json:"asset"`
	Properties any             `json:"properties,omitempty"`
	CreatedAt  time.Time       `json:"created_at,omitzero"`
	LastSeen   time.Time       `json:"last_seen,omitzero"`
	Evidence   []EvidenceItem  `json:"evidence"`
	Sources    []string        `json:"sources"`
	Relations  []RelationCount `json:"relations"`
	// Capped is set when the asset has more relationships than one request
	// reads: the counts are of those read.
	Capped    bool           `json:"capped,omitempty"`
	Ownership lens.Ownership `json:"ownership"`
	// Hosting is who hosts or runs the asset, and, with no owner, what is
	// missing and the lookup that would find one.
	Hosting lens.Hosting `json:"hosting"`
	// RegistrantGroup is, for an organization that operates networks, the
	// organizations its networks are registered to when their registry
	// records share contacts; shown only, never recorded.
	RegistrantGroup *lens.RegistrantGroup `json:"registrant_group,omitempty"`
	// Organizations are, for an organization, its other names and the
	// organizations it is recorded as related to.
	Organizations *lens.RelatedOrganizations `json:"organizations,omitempty"`
	// Whereabouts is, for an IP address, where the sources place it and
	// whether the countries they state disagree.
	Whereabouts *lens.IPWhereabouts `json:"whereabouts,omitempty"`
	// Screenshot is, for a crawled page, the image a browser took of it,
	// when the folder of screenshots holds it.
	Screenshot *Screenshot `json:"screenshot,omitempty"`
	// Declared is, for a crawled page, the components its status page
	// reports and the subprocessors its list names; for an organization,
	// the pages that name it as a subprocessor.
	Declared *lens.Declarations `json:"declared,omitempty"`
}

// EvidenceItem is one piece of evidence for an asset: a source that
// recorded it, or a property a collector stored.
type EvidenceItem struct {
	Source    string    `json:"source,omitempty"`
	Kind      string    `json:"kind"`
	Property  any       `json:"property,omitempty"`
	CreatedAt time.Time `json:"created_at,omitzero"`
	LastSeen  time.Time `json:"last_seen,omitzero"`
}

// Detail reads everything the database holds about one asset.
func (e Explorer) Detail(ctx context.Context, id string) (AssetDetail, error) {
	a, err := e.Asset(ctx, id)
	if err != nil {
		return AssetDetail{}, err
	}

	d := AssetDetail{Asset: NodeOf(a), Properties: a.Content, CreatedAt: a.CreatedAt, LastSeen: a.LastSeen,
		Evidence: []EvidenceItem{}, Sources: []string{}, Relations: []RelationCount{}}
	ev, err := e.Graph.Evidence(ctx, id, MaxEvidence)
	if err == nil {
		d.Screenshot = e.screenshotIn(ev)
		for _, v := range ev {
			src := v.Collector
			if src == "" {
				src = v.SourceID
			}
			d.Evidence = append(d.Evidence, EvidenceItem{Source: src, Kind: v.Kind, Property: v.Property,
				CreatedAt: v.CreatedAt, LastSeen: v.LastSeen})
			if src != "" && !slices.Contains(d.Sources, src) {
				d.Sources = append(d.Sources, src)
			}
		}
	}

	counts := map[[2]string]int{}
	for _, dir := range []string{"out", "in"} {
		rels, more, err := e.relationsOf(ctx, id, dir, MaxNeighborEdges)
		if err != nil {
			return AssetDetail{}, err
		}
		d.Capped = d.Capped || more
		for _, r := range rels {
			counts[[2]string{r.Label, dir}]++
		}
	}
	for k, n := range counts {
		d.Relations = append(d.Relations, RelationCount{Label: k[0], Direction: k[1], Count: n})
	}
	sort.Slice(d.Relations, func(i, j int) bool {
		a, b := d.Relations[i], d.Relations[j]
		if a.Direction != b.Direction {
			return a.Direction > b.Direction // out first
		}
		return a.Label < b.Label
	})

	if owners, err := e.Owners(ctx, []string{id}); err == nil {
		d.Ownership = owners[id]
		if e.Schema != nil {
			d.Hosting = lens.HostingOf(ctx, e.Graph, e.Schema, a, d.Ownership)
		}
	}
	d.RegistrantGroup = lens.RegistrantGroupOf(ctx, e.Graph, a)
	d.Organizations = lens.RelatedOrganizationsOf(ctx, e.Graph, a)
	d.Whereabouts = lens.IPWhereaboutsOf(ctx, e.Graph, a)
	if ev == nil {
		ev = []graph.Evidence{}
	}
	d.Declared = lens.DeclarationsOf(ctx, e.Graph, a, ev)
	return d, nil
}

// RelationDetail is everything the database holds about one relation: its
// two ends, its own fields (such as a port relation's port and protocol),
// when it was first and last seen, and the evidence for it.
type RelationDetail struct {
	Relation   Edge           `json:"relation"`
	From       Node           `json:"from"`
	To         Node           `json:"to"`
	Properties any            `json:"properties,omitempty"`
	CreatedAt  time.Time      `json:"created_at,omitzero"`
	LastSeen   time.Time      `json:"last_seen,omitzero"`
	Evidence   []EvidenceItem `json:"evidence"`
	Sources    []string       `json:"sources"`
}

// Relation reads everything the database holds about the relation with the
// ID, found among the relations with its label leaving the asset from (the
// explorer knows both from the drawing).
func (e Explorer) Relation(ctx context.Context, id, from, label string) (RelationDetail, error) {
	if e.Graph == nil {
		return RelationDetail{}, errors.New("no database is open")
	}
	if id == "" || from == "" {
		return RelationDetail{}, errors.New("a relation and the asset it leaves are needed")
	}
	r, err := e.findRelation(ctx, id, from, label)
	if err != nil {
		return RelationDetail{}, err
	}

	d := RelationDetail{Relation: edgeOf(r), Properties: r.Content, CreatedAt: r.CreatedAt, LastSeen: r.LastSeen,
		Evidence: []EvidenceItem{}, Sources: []string{}}
	ends := e.assets(ctx, []string{r.FromID, r.ToID})
	d.From = NodeOf(ends[r.FromID])
	d.To = NodeOf(ends[r.ToID])
	if d.From.ID == "" {
		d.From = Node{ID: r.FromID, Label: r.FromID}
	}
	if d.To.ID == "" {
		d.To = Node{ID: r.ToID, Label: r.ToID}
	}
	// a relation's tags are read as a relation's: its ID can be an asset's too
	if er, ok := e.Graph.(graph.EdgeEvidenceReader); ok {
		if ev, err := er.EdgeEvidence(ctx, r.ID, MaxEvidence); err == nil {
			for _, v := range ev {
				src := v.Collector
				if src == "" {
					src = v.SourceID
				}
				d.Evidence = append(d.Evidence, EvidenceItem{Source: src, Kind: v.Kind, Property: v.Property,
					CreatedAt: v.CreatedAt, LastSeen: v.LastSeen})
				if src != "" && !slices.Contains(d.Sources, src) {
					d.Sources = append(d.Sources, src)
				}
			}
		}
	}
	return d, nil
}

// findRelation reads the relations with the label leaving from, a page at a
// time where the database pages them, until it finds the one with the ID.
func (e Explorer) findRelation(ctx context.Context, id, from, label string) (graph.Relation, error) {
	if p, ok := e.Graph.(graph.PagedGraph); ok {
		cursor := ""
		for read := 0; read < MaxNeighborEdges; {
			edges, next, err := p.EdgesPage(ctx, from, "out", label, time.Time{}, cursor, edgePage)
			if err != nil {
				return graph.Relation{}, err
			}
			for _, r := range edges {
				if r.ID == id {
					return r, nil
				}
			}
			read += len(edges)
			if next == "" || len(edges) == 0 {
				break
			}
			cursor = next
		}
		return graph.Relation{}, errors.New("no such relation")
	}
	edges, err := e.Graph.Edges(ctx, from, "out", label, time.Time{})
	if err != nil {
		return graph.Relation{}, err
	}
	for _, r := range edges {
		if r.ID == id {
			return r, nil
		}
	}
	return graph.Relation{}, errors.New("no such relation")
}

// Owners finds the organizations owning each of the assets (at most
// MaxOwnerAssets), with the relationships that lead to each.
func (e Explorer) Owners(ctx context.Context, ids []string) (map[string]lens.Ownership, error) {
	if e.Graph == nil {
		return nil, errors.New("no database is open")
	}
	if len(ids) > MaxOwnerAssets {
		return nil, errors.New("too many assets in one owner request")
	}

	read := e.assets(ctx, ids)
	list := make([]graph.Asset, 0, len(read))
	for _, id := range ids {
		if a, ok := read[id]; ok {
			list = append(list, a)
		}
	}
	return lens.OwnersOf(ctx, e.Graph, e.Schema, list, lens.LensLimits{})
}

// searcher is the value search of the database (oamrepo.Adapter and the
// cached graph), declared here by its method.
type searcher interface {
	FindByAttribute(ctx context.Context, assetType, key, value string, contains bool, limit int) ([]graph.Asset, bool, error)
}

// SearchHit is an asset a search found, and the field that matched.
type SearchHit struct {
	Node
	Field string `json:"field"`
}

// Bounds of a search.
const (
	MaxSearchHits = 50
	searchPerKey  = 10
	minSearchLen  = 2
)

// Search finds assets whose searchable fields contain the text, of the
// types given (every type when none): a person by name, a street address,
// a phone number, a domain. An asset ID finds that asset.
func (e Explorer) Search(ctx context.Context, text string, types []string,
	fields []graph.AssetSearchSchema) ([]SearchHit, error) {
	if e.Graph == nil {
		return nil, errors.New("no database is open")
	}
	text = strings.TrimSpace(text)
	if len(text) < minSearchLen {
		return nil, errors.New("search for at least two characters")
	}

	hits := []SearchHit{}
	seen := map[string]bool{}
	add := func(a graph.Asset, field string) bool {
		if seen[a.ID] || !has(types, a.Type) {
			return len(hits) < MaxSearchHits
		}
		seen[a.ID] = true
		hits = append(hits, SearchHit{Node: NodeOf(a), Field: field})
		return len(hits) < MaxSearchHits
	}
	if a, err := e.Graph.GetAsset(ctx, text); err == nil {
		add(a, "id")
	}

	s, ok := e.Graph.(searcher)
	if !ok {
		return hits, nil
	}
	for _, schema := range fields {
		if !has(types, schema.Type) {
			continue
		}
		for _, f := range schema.Fields {
			if err := ctx.Err(); err != nil {
				return hits, err
			}
			found, _, err := s.FindByAttribute(ctx, schema.Type, f, text, true, searchPerKey)
			if err != nil {
				continue
			}
			for _, a := range found {
				if !add(a, f) {
					return hits, nil
				}
			}
		}
	}
	return hits, nil
}
