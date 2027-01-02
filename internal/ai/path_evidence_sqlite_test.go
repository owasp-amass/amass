// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ai

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/oamrepo"
	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
	dbt "github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/general"
	"github.com/owasp-amass/open-asset-model/org"
)

// Path evidence read from a real SQLite Asset Database through the adapter.
func TestEdgeProvenanceDoesNotAliasEntityTagsOnSQLite(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "collision-fixture.db")
	db, err := assetdb.New(sqlite3.SQLite, path)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = db.Close() }()
	parent, err := db.CreateAsset(ctx, &org.Organization{ID: "synthetic-parent", Name: "Synthetic Parent"})
	if err != nil {
		t.Fatal(err)
	}

	child, err := db.CreateAsset(ctx, &org.Organization{ID: "synthetic-child", Name: "Synthetic Child"})
	if err != nil {
		t.Fatal(err)
	}

	edge, err := db.CreateEdge(ctx, &dbt.Edge{
		Relation:   &general.SimpleRelation{Name: "subsidiary"},
		FromEntity: parent, ToEntity: child,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateEntityProperty(ctx, parent,
		&general.SourceProperty{DataSource: "synthetic-asset-source", Confidence: 40}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateEdgeProperty(ctx, edge,
		&general.SourceProperty{DataSource: "synthetic-edge-source", Confidence: 90}); err != nil {
		t.Fatal(err)
	}

	adapter := oamrepo.Adapter{Repo: db}
	got, err := adapter.EdgeEvidence(ctx, edge.ID, 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].SourceID != "synthetic-edge-source" || got[0].SubjectID != edge.ID {
		t.Fatalf("edge tags misattributed to asset ID: %+v (asset ID %s, edge ID %s)", got, parent.ID, edge.ID)
	}

	dossier, err := EvaluatePathEvidence(ctx, adapter, graph.DefaultLimits(), []graph.PlanMatch{{
		Nodes: []graph.Asset{{ID: parent.ID, Type: "Organization"}, {ID: child.ID, Type: "Organization"}},
		Edges: []graph.Relation{
			{ID: edge.ID, FromID: parent.ID, ToID: child.ID, Label: "subsidiary", Type: "SimpleRelation"},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(dossier.Paths) != 1 || len(dossier.Paths[0].Edges) != 1 ||
		dossier.Paths[0].Edges[0].Status != "single_source" {
		t.Fatalf("database-backed edge dossier misclassified: %+v", dossier)
	}

	t.Logf("SQLite asset ID=%s edge ID=%s exact edge source=%s", parent.ID, edge.ID, got[0].SourceID)
}

func TestUntaggedEdgeReturnsEmptyEvidenceOnSQLite(t *testing.T) {
	ctx := context.Background()
	db, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "untagged-fixture.db"))
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = db.Close() }()
	from, err := db.CreateAsset(ctx, &org.Organization{ID: "synthetic-untagged-parent", Name: "Untagged Parent"})
	if err != nil {
		t.Fatal(err)
	}

	to, err := db.CreateAsset(ctx, &org.Organization{ID: "synthetic-untagged-child", Name: "Untagged Child"})
	if err != nil {
		t.Fatal(err)
	}

	edge, err := db.CreateEdge(ctx, &dbt.Edge{
		Relation: &general.SimpleRelation{Name: "subsidiary"}, FromEntity: from, ToEntity: to,
	})
	if err != nil {
		t.Fatal(err)
	}

	adapter := oamrepo.Adapter{Repo: db}
	tags, err := adapter.EdgeEvidence(ctx, edge.ID, 8)
	if err != nil {
		t.Fatalf("untagged edge is missing provenance, not a database error: %v", err)
	}
	if len(tags) != 0 {
		t.Fatalf("expected zero tags on untagged edge, got %+v", tags)
	}

	// The same untagged edge must produce a usable path dossier. The
	// investigation should be able to answer from the stored graph even
	// while flagging missing source support.
	dossier, err := EvaluatePathEvidence(ctx, adapter, graph.DefaultLimits(), []graph.PlanMatch{{
		Nodes: []graph.Asset{{ID: from.ID, Type: "Organization"}, {ID: to.ID, Type: "Organization"}},
		Edges: []graph.Relation{{ID: edge.ID, FromID: from.ID, ToID: to.ID, Label: "subsidiary", Type: "SimpleRelation"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(dossier.Paths) != 1 || len(dossier.Paths[0].Edges) != 1 {
		t.Fatalf("missing dossier for untagged edge: %+v", dossier)
	}

	report := dossier.Paths[0]
	if report.Status != "limited_source_support" || report.Edges[0].Status != "no_attributed_sources" ||
		report.VerifiedOwnership || dossier.Truncated {
		t.Fatalf("missing source support incorrectly assessed: %+v", report)
	}

	t.Logf("UNTAGGED RELATION: edge=%s status=%s path=%s; investigation continues", edge.ID,
		report.Edges[0].Status, report.Status)
}
