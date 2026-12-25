// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attribution

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/owasp-amass/amass/v5/config"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v5/internal/review"
	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	"github.com/owasp-amass/open-asset-model/url"
)

// A run asks, while it goes on, how an organization whose website is a page
// of another's site relates to it, once, and writes nothing.
func TestIncrementalPassAsksAboutWebsiteUnits(t *testing.T) {
	db, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "units.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := t.Context()
	store := func(a oam.Asset) *dbt.Entity {
		t.Helper()
		e, err := db.CreateAsset(ctx, a)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	link := func(from *dbt.Entity, label string, to *dbt.Entity) {
		t.Helper()
		if _, err := db.CreateEdge(ctx, &dbt.Edge{Relation: &oamgen.SimpleRelation{Name: label}, FromEntity: from,
			ToEntity: to}); err != nil {
			t.Fatal(err)
		}
	}
	uni := store(&oamorg.Organization{ID: "uni", Name: "Utica University"})
	arts := store(&oamorg.Organization{ID: "arts", Name: "Utica University Arts"})
	store(&dns.FQDN{Name: "utica.edu"})
	link(uni, "website", store(&url.URL{Raw: "https://www.utica.edu/", Scheme: "https", Host: "www.utica.edu", Port: 443, Path: "/"}))
	link(arts, "website", store(&url.URL{Raw: "https://www.utica.edu/arts", Scheme: "https", Host: "www.utica.edu", Port: 443,
		Path: "/arts"}))

	journal := review.OpenJournal(filepath.Join(t.TempDir(), "review.jsonl"), db)
	sess := &fakeSession{id: uuid.New(), ctx: ctx, cfg: config.NewConfig(), db: db, scope: &fakeScope{org: "none"},
		backlog: &fakeBacklog{}, stats: &et.SessionStats{}}
	tr := &tracker{p: NewAttribution().(*plugin), sess: sess, mode: config.AttributionJournal, journal: journal,
		orgs: map[string]*dbt.Entity{}, allOrgs: map[string]*dbt.Entity{}, dupProcessed: map[string]string{}}
	touchOrgs(tr, map[string]*dbt.Entity{"uni": uni, "arts": arts})

	adapter := oamrepo.Adapter{Repo: db}
	tr.incrementalProposals(context.Background(), adapter)
	tr.recordWebsiteUnits(context.Background(), adapter)

	entries, err := journal.OwnershipEntries()
	if err != nil || len(entries) != 1 {
		t.Fatalf("asked %+v %v", entries, err)
	}
	if e := entries[0]; e.Status != review.ProposalPending || e.Proposal.Kind != review.ProposalKindOrgUnit ||
		e.Proposal.OwnerID != uni.ID || e.Proposal.AssetID != arts.ID {
		t.Errorf("asked %+v", e)
	}
}
