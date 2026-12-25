// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package oamrepo

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/contact"
	"github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// Two organizations at one address, one with a name that spells the other's
// initials, are compared when they share an identifier that says who they are,
// and not for sharing an aircraft: one can have sold it to the other.
func TestSharedAircraftMakesNoDuplicateCandidates(t *testing.T) {
	for idType, want := range map[string]int{"lei_code": 1, graph.AircraftIdentifier: 0} {
		repo, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "assets.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = repo.Close() })
		ctx := context.Background()
		asset := func(a oam.Asset) *dbt.Entity {
			t.Helper()
			ent, err := repo.CreateAsset(ctx, a)
			if err != nil {
				t.Fatal(err)
			}
			return ent
		}

		shared := asset(&general.Identifier{UniqueID: idType + ":N0AC1", ID: "N0AC1", Type: idType})
		address := asset(&contact.StreetAddress{Address: "1 Example Way, Anytown, NY 13500", BuildingNumber: "1",
			StreetName: "Example Way", City: "Anytown", Province: "NY", PostalCode: "13500", Country: "US"})
		for id, name := range map[string]string{"a": "acme widget manufacturing group", "b": "awmg"} {
			org := asset(&oamorg.Organization{ID: id, Name: name})
			for label, to := range map[string]*dbt.Entity{"id": shared, "legal_address": address} {
				if _, err := repo.CreateEdge(ctx, &dbt.Edge{Relation: &general.SimpleRelation{Name: label},
					FromEntity: org, ToEntity: to}); err != nil {
					t.Fatal(err)
				}
			}
		}

		r, err := lens.FindDuplicateOrganizations(ctx, New(repo, nil))
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Candidates) != want {
			t.Errorf("sharing a %s: %d candidates, want %d: %+v", idType, len(r.Candidates), want, r.Candidates)
		}
	}
}
