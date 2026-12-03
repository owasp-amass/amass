// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
)

func TestEdgeEndsAndFQDNScopeOnSQLite(t *testing.T) {
	repo, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "batch.db"))
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = repo.Close() }()
	ctx := context.Background()

	root, err := repo.CreateAsset(ctx, &oamdns.FQDN{Name: "scope.example"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		child, err := repo.CreateAsset(ctx, &oamdns.FQDN{Name: fmt.Sprintf("h%d.scope.example", i)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := repo.CreateEdge(ctx, &dbt.Edge{FromEntity: root, ToEntity: child,
			Relation: &oamgen.SimpleRelation{Name: "node"}}); err != nil {
			t.Fatal(err)
		}

		grand, err := repo.CreateAsset(ctx, &oamdns.FQDN{Name: fmt.Sprintf("w.h%d.scope.example", i)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := repo.CreateEdge(ctx, &dbt.Edge{FromEntity: child, ToEntity: grand,
			Relation: &oamgen.SimpleRelation{Name: "node"}}); err != nil {
			t.Fatal(err)
		}
	}

	edges, err := repo.OutgoingEdges(ctx, root, time.Time{}, "node")
	if err != nil {
		t.Fatal(err)
	}

	ends := EdgeEnds(ctx, repo, edges, false)
	if len(ends) != 3 {
		t.Fatalf("ends = %v", ends)
	}
	if got := EntitiesByIds(ctx, repo, []string{root.ID, "987654321"}); len(got) != 1 || got[root.ID] == nil {
		t.Fatalf("by ids = %v", got)
	}

	found, err := FindByFQDNScope(ctx, repo, root, time.Time{})
	if err != nil || len(found) != 7 {
		t.Fatalf("scope found %d, %v", len(found), err)
	}
}

// readCounter counts the reads EachEdgeEnd makes of a repository.
type readCounter struct {
	repository.Repository
	batches, singles int
}

func (r *readCounter) FindEntitiesByIds(ctx context.Context, ids []string) ([]*dbt.Entity, error) {
	r.batches++
	return r.Repository.(interface {
		FindEntitiesByIds(context.Context, []string) ([]*dbt.Entity, error)
	}).FindEntitiesByIds(ctx, ids)
}

func (r *readCounter) FindEntityById(ctx context.Context, id string) (*dbt.Entity, error) {
	r.singles++
	return r.Repository.FindEntityById(ctx, id)
}

// EachEdgeEnd yields every edge with its far end, in order, reads the ends
// a batch at a time, stops reading when the loop stops, and leaves out an
// edge whose end is gone.
func TestEachEdgeEndReadsInBatchesAndStopsEarly(t *testing.T) {
	sql, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "each.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sql.Close() }()
	ctx := context.Background()

	root, err := sql.CreateAsset(ctx, &oamdns.FQDN{Name: "each.example"})
	if err != nil {
		t.Fatal(err)
	}
	const hosts = 2*endsBatch + 5
	var children []*dbt.Entity
	for i := 0; i < hosts; i++ {
		child, err := sql.CreateAsset(ctx, &oamdns.FQDN{Name: fmt.Sprintf("h%03d.each.example", i)})
		if err != nil {
			t.Fatal(err)
		}
		children = append(children, child)
	}
	// built here, in a known order, as a plugin holds them after a read
	var edges []*dbt.Edge
	for _, child := range children {
		edges = append(edges, &dbt.Edge{FromEntity: root, ToEntity: child,
			Relation: &oamgen.SimpleRelation{Name: "node"}})
	}

	repo := &readCounter{Repository: sql}
	var n int
	for edge, ent := range EachEdgeEnd(ctx, repo, edges, false) {
		if edge != edges[n] || ent == nil || ent.ID != children[n].ID {
			t.Fatalf("edge %d came with the entity %v", n, ent)
		}
		n++
	}
	if n != hosts || repo.batches != 3 || repo.singles != 0 {
		t.Errorf("%d ends in %d batch reads and %d single reads, want %d in 3 and 0", n, repo.batches,
			repo.singles, hosts)
	}

	// the source of every edge is the root: one entity, read once a batch
	repo = &readCounter{Repository: sql}
	for _, ent := range EachEdgeEnd(ctx, repo, edges[:3], true) {
		if ent.ID != root.ID {
			t.Fatalf("the source of an edge is %s, want the root", ent.ID)
		}
	}

	// a loop that stops at its first match reads one batch
	repo = &readCounter{Repository: sql}
	for range EachEdgeEnd(ctx, repo, edges, false) {
		break
	}
	if repo.batches != 1 || repo.singles != 0 {
		t.Errorf("a loop that stopped at once made %d batch reads and %d single reads, want 1 and 0",
			repo.batches, repo.singles)
	}

	// an edge with no end, and one whose end is not stored, are left out
	gone := &dbt.Edge{FromEntity: root, ToEntity: &dbt.Entity{ID: "987654321"}}
	n = 0
	for edge := range EachEdgeEnd(ctx, sql, []*dbt.Edge{nil, {FromEntity: root}, gone, edges[0]}, false) {
		if edge != edges[0] {
			t.Errorf("an edge without a stored end was yielded: %+v", edge)
		}
		n++
	}
	if n != 1 {
		t.Errorf("%d edges were yielded, want the one with a stored end", n)
	}
}
