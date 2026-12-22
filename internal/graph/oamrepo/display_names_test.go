// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package oamrepo

import (
	"context"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// An organization stored under its normalized name is labelled by the name
// it was recorded under as written; a claim of another name, or none,
// leaves the stored name. The stored name is unchanged for matching.
func TestOrganizationsShowTheirWrittenName(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := mergeFixture{t: t, ctx: ctx, repo: openSQLite(t, "display.db")}

	acme := f.asset(&oamorg.Organization{ID: "acme:1", Name: "acme"})
	other := f.asset(&oamgen.Identifier{UniqueID: oamgen.OrganizationName + ":Example Holdings", ID: "Example Holdings",
		Type: oamgen.OrganizationName})
	f.edge(acme, other, "id", "")
	written := f.asset(&oamgen.Identifier{UniqueID: oamgen.OrganizationName + ":Acme Corporation",
		ID: "Acme Corporation", Type: oamgen.OrganizationName})
	f.edge(acme, written, "id", "")
	plain := f.asset(&oamorg.Organization{ID: "plain:1", Name: "example university"})

	a := New(f.repo, nil)
	got, err := a.GetAsset(ctx, acme.ID)
	if err != nil {
		t.Fatal(err)
	}
	if graph.AssetLabel(got) != "Acme Corporation" || graph.ContentString(got, "name") != "acme" {
		t.Errorf("label %q, stored name %q", graph.AssetLabel(got), graph.ContentString(got, "name"))
	}
	batch, err := a.GetAssets(ctx, []string{acme.ID, plain.ID})
	if err != nil {
		t.Fatal(err)
	}
	if graph.AssetLabel(batch[acme.ID]) != "Acme Corporation" || graph.AssetLabel(batch[plain.ID]) != "example university" {
		t.Errorf("batch labels %q, %q", graph.AssetLabel(batch[acme.ID]), graph.AssetLabel(batch[plain.ID]))
	}
}
