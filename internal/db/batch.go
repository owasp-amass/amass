// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"iter"
	"slices"

	"github.com/owasp-amass/asset-db/repository"
	dbt "github.com/owasp-amass/asset-db/types"
)

// maxEntitiesByIds is the most IDs asset-db's FindEntitiesByIds reads at once.
const maxEntitiesByIds = 1000

// EntitiesByIds returns the entities with the given IDs, by ID: in batches
// with asset-db's FindEntitiesByIds when the repository has it, otherwise
// one at a time. An ID with no entity, or that fails to read, is absent.
func EntitiesByIds(ctx context.Context, db repository.Repository, ids []string) map[string]*dbt.Entity {
	out := make(map[string]*dbt.Entity, len(ids))
	if batch, ok := db.(interface {
		FindEntitiesByIds(context.Context, []string) ([]*dbt.Entity, error)
	}); ok {
		for chunk := range slices.Chunk(ids, maxEntitiesByIds) {
			ents, err := batch.FindEntitiesByIds(ctx, chunk)
			if err != nil {
				break // read the rest one at a time
			}
			for _, e := range ents {
				out[e.ID] = e
			}
		}
	}
	for _, id := range ids {
		if _, done := out[id]; done {
			continue
		}
		if e, err := db.FindEntityById(ctx, id); err == nil && e != nil {
			out[id] = e
		}
	}

	return out
}

// endsBatch is how many far ends EachEdgeEnd reads at a time: few enough
// that a loop stopping at its first match reads little it does not use,
// and enough that a long list costs a hundredth of the reads.
const endsBatch = 100

// edgeEnd returns the ID of the far end of e: its destination, or its
// source when in is true. It is "" for an edge without that end.
func edgeEnd(e *dbt.Edge, in bool) string {
	switch {
	case e == nil:
		return ""
	case in && e.FromEntity != nil:
		return e.FromEntity.ID
	case !in && e.ToEntity != nil:
		return e.ToEntity.ID
	}
	return ""
}

// edgeEnds returns the far ends of edges: their destinations, or their
// sources when in is true.
func edgeEnds(edges []*dbt.Edge, in bool) []string {
	ids := make([]string, 0, len(edges))
	for _, e := range edges {
		if id := edgeEnd(e, in); id != "" {
			ids = append(ids, id)
		}
	}

	return ids
}

// EdgeEnds reads the entities at the far ends of edges, by ID: their
// destinations, or their sources when in is true. It reads them all, so it
// is for code that uses them all; a loop that may stop early ranges over
// EachEdgeEnd.
func EdgeEnds(ctx context.Context, db repository.Repository, edges []*dbt.Edge, in bool) map[string]*dbt.Entity {
	return EntitiesByIds(ctx, db, edgeEnds(edges, in))
}

// EachEdgeEnd yields each of edges with the entity at its far end (its
// destination, or its source when in is true), in order. The entities are
// read a batch at a time as the loop advances: a loop over many edges
// costs few reads, and one that stops early does not read the rest. An
// edge whose end has no entity, or fails to read, is left out, so the
// entity is never nil. It replaces reading one entity for each edge with
// FindEntityById inside a loop.
func EachEdgeEnd(ctx context.Context, db repository.Repository, edges []*dbt.Edge, in bool) iter.Seq2[*dbt.Edge, *dbt.Entity] {
	return func(yield func(*dbt.Edge, *dbt.Entity) bool) {
		for batch := range slices.Chunk(edges, endsBatch) {
			ends := EdgeEnds(ctx, db, batch, in)
			for _, e := range batch {
				if ent := ends[edgeEnd(e, in)]; ent != nil && !yield(e, ent) {
					return
				}
			}
		}
	}
}
