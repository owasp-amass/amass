// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package oamrepo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	neo4jrepo "github.com/owasp-amass/asset-db/repository/neo4j"
	dbt "github.com/owasp-amass/asset-db/types"
)

func (a Adapter) Edges(ctx context.Context, id, direction, label string, since time.Time) ([]graph.Relation, error) {
	if a.Repo == nil {
		return nil, errors.New("missing OAM repository")
	}

	defer a.Stats.record("Edges", time.Now())

	// The edge readers use only the entity's ID, so the entity is not
	// fetched first; an ID with no entity has no edges.
	ent := &dbt.Entity{ID: id}
	labels := storedLabels(label)
	var found []graph.Relation
	convertEdges := func(edges []*dbt.Edge, dir string) error {
		for _, edge := range edges {
			if edge == nil || edge.Relation == nil || edge.FromEntity == nil || edge.ToEntity == nil {
				return errors.New("invalid edge")
			}
			if label != "" && schemaLabel(edge.Relation) != label {
				continue
			}

			found = append(found, graph.Relation{ID: edge.ID, FromID: edge.FromEntity.ID, ToID: edge.ToEntity.ID,
				Label: schemaLabel(edge.Relation), Type: string(edge.Relation.RelationType()), Direction: dir,
				Content: edge.Relation, CreatedAt: edge.CreatedAt, LastSeen: edge.LastSeen})
		}

		return nil
	}
	// asset-db reports an entity with no matching edges as an error.
	if direction == "in" || direction == "both" {
		edges, err := a.Repo.IncomingEdges(ctx, ent, since, labels...)
		if err != nil && !emptyEdgeLookup(err) {
			return nil, err
		}
		if err := convertEdges(edges, "in"); err != nil {
			return nil, err
		}
	}
	if direction == "out" || direction == "both" {
		edges, err := a.Repo.OutgoingEdges(ctx, ent, since, labels...)
		if err != nil && !emptyEdgeLookup(err) {
			return nil, err
		}
		if err := convertEdges(edges, "out"); err != nil {
			return nil, err
		}
	}

	return found, nil
}

// EdgesLimited requires a repository that bounds edge reads on the server.
// SQLite and PostgreSQL need asset-db's ReadEdgesLimited (not yet in the
// released asset-db); Neo4j is bounded here with a LIMIT Cypher query over
// released asset-db APIs. Any other repository fails closed.
func (a Adapter) EdgesLimited(ctx context.Context, id, direction, label string, since time.Time, limit int) ([]graph.Relation, bool, error) {
	if a.Repo == nil {
		return nil, false, errors.New("missing repository")
	}

	bounded, ok := a.Repo.(interface {
		ReadEdgesLimited(context.Context, *dbt.Entity, string, time.Time, int, ...string) ([]*dbt.Edge, bool, error)
	})
	neo, isNeo := a.Repo.(*neo4jrepo.NeoRepository)
	if !ok && !isNeo {
		return nil, false, errors.New("asset-db version lacks bounded edge reader; upgrade the repository dependency")
	}

	defer a.Stats.record("EdgesLimited", time.Now())

	// The edge readers use only the entity's ID, so the entity is not
	// fetched: that saved two queries on every read.
	ent := &dbt.Entity{ID: id}
	labels := storedLabels(label)
	var edges []*dbt.Edge
	var more bool
	var err error
	if ok {
		edges, more, err = bounded.ReadEdgesLimited(ctx, ent, direction, since, limit, labels...)
	} else {
		edges, more, err = neo4jEdgesLimited(ctx, neo, a.Neo4jDatabase, ent, direction, since, limit, labels...)
	}
	if err != nil {
		return nil, false, err
	}
	if len(edges) > limit {
		return nil, false, errors.New("repository violated bounded edge limit")
	}

	out := make([]graph.Relation, 0, len(edges))
	for _, e := range edges {
		if e == nil || e.Relation == nil || e.FromEntity == nil || e.ToEntity == nil {
			return nil, false, errors.New("malformed bounded edge")
		}

		if label != "" && schemaLabel(e.Relation) != label {
			continue
		}

		dir := "out"
		if e.ToEntity.ID == id {
			dir = "in"
		}

		out = append(out,
			graph.Relation{
				ID:        e.ID,
				FromID:    e.FromEntity.ID,
				ToID:      e.ToEntity.ID,
				Label:     schemaLabel(e.Relation),
				Type:      string(e.Relation.RelationType()),
				Direction: dir,
				Content:   e.Relation,
				CreatedAt: e.CreatedAt,
				LastSeen:  e.LastSeen,
			})
	}

	return out, more, nil
}

var _ graph.BoundedGraph = Adapter{}

// EdgesPage reads the page of edges after cursor, newest first, so a lens
// can read past the first EdgesLimited page. cursor is "" for the first
// page; the returned cursor is "" after the last one. SQLite and PostgreSQL
// page in asset-db (ReadEdgesPage); Neo4j pages here.
func (a Adapter) EdgesPage(ctx context.Context, id, direction, label string, since time.Time, cursor string, limit int) ([]graph.Relation, string, error) {
	if a.Repo == nil {
		return nil, "", errors.New("missing repository")
	}

	var after *dbt.EdgeCursor
	if cursor != "" {
		after = &dbt.EdgeCursor{}
		if err := json.Unmarshal([]byte(cursor), after); err != nil {
			return nil, "", fmt.Errorf("invalid edge cursor: %w", err)
		}
	}

	defer a.Stats.record("EdgesPage", time.Now())
	ent := &dbt.Entity{ID: id}
	pager, ok := a.Repo.(interface {
		ReadEdgesPage(context.Context, *dbt.Entity, string, time.Time, *dbt.EdgeCursor, int, ...string) ([]*dbt.Edge, *dbt.EdgeCursor, error)
	})
	neo, isNeo := a.Repo.(*neo4jrepo.NeoRepository)

	labels := storedLabels(label)
	var edges []*dbt.Edge
	var next *dbt.EdgeCursor
	var err error
	switch {
	case ok:
		edges, next, err = pager.ReadEdgesPage(ctx, ent, direction, since, after, limit, labels...)
	case isNeo:
		edges, next, err = neo4jEdgesPage(ctx, neo, a.Neo4jDatabase, ent, direction, since, after, limit, labels...)
	default:
		return nil, "", errors.New("asset-db version lacks paged edge reads; upgrade the repository dependency")
	}
	if err != nil {
		return nil, "", err
	}
	if len(edges) > limit {
		return nil, "", errors.New("repository violated bounded edge limit")
	}

	out := make([]graph.Relation, 0, len(edges))
	for _, e := range edges {
		if e == nil || e.Relation == nil || e.FromEntity == nil || e.ToEntity == nil {
			return nil, "", errors.New("malformed paged edge")
		}
		if label != "" && schemaLabel(e.Relation) != label {
			continue
		}

		dir := "out"
		if e.ToEntity.ID == id {
			dir = "in"
		}

		out = append(out, graph.Relation{ID: e.ID, FromID: e.FromEntity.ID, ToID: e.ToEntity.ID,
			Label: schemaLabel(e.Relation), Type: string(e.Relation.RelationType()), Direction: dir,
			Content: e.Relation, CreatedAt: e.CreatedAt, LastSeen: e.LastSeen})
	}

	if next == nil {
		return out, "", nil
	}

	raw, err := json.Marshal(next)
	if err != nil {
		return nil, "", err
	}

	return out, string(raw), nil
}
