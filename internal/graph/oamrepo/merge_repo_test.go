// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package oamrepo

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/lens"
	"github.com/owasp-amass/amass/v6/internal/review"
	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository"
	"github.com/owasp-amass/asset-db/repository/postgres"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
	"github.com/owasp-amass/open-asset-model/contact"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oampeople "github.com/owasp-amass/open-asset-model/people"
)

func TestMergeAndUnmergeOrganizationsOnSQLite(t *testing.T) {
	repo, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "merge.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()

	mergeAndUnmerge(t, repo)
}

// TestMergeAndUnmergeOrganizationsOnPostgres runs the same merge against
// the empty PostgreSQL database named by AMASS_TEST_POSTGRES_MERGE_DSN.
func TestMergeAndUnmergeOrganizationsOnPostgres(t *testing.T) {
	dsn := os.Getenv("AMASS_TEST_POSTGRES_MERGE_DSN")
	if dsn == "" {
		t.Skip("AMASS_TEST_POSTGRES_MERGE_DSN is not set")
	}

	repo, err := assetdb.New(postgres.Postgres, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()

	mergeAndUnmerge(t, repo)
}

// TestMergeKeepsEveryName checks that a merge shows the more complete name
// (the full name, not its acronym) and keeps the other as a name claim, and
// that undoing it gives the survivor its name back.
func TestMergeKeepsEveryName(t *testing.T) {
	repo, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "names.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := mergeFixture{t: t, ctx: ctx, repo: repo}
	adapter := Adapter{Repo: repo}

	// The survivor holds the acronym; the duplicate holds the full name.
	surv := f.asset(&oamorg.Organization{ID: "oclc:surv", Name: "OCLC"})
	dup := f.asset(&oamorg.Organization{ID: "oclc:dup", Name: "Online Computer Library Center"})

	rec, err := adapter.MergeOrganizations(ctx, surv.ID, dup.ID, 90)
	if err != nil {
		t.Fatal(err)
	}
	if so := f.org(surv.ID); so.Name != "Online Computer Library Center" || so.LegalName != "" {
		t.Errorf("the survivor after the merge: %+v", so)
	}
	if got := f.nameClaims(surv); len(got) != 1 || got[0] != "OCLC" {
		t.Errorf("name claims after the merge: %v", got)
	}
	// the acronym still finds the organization
	if res, err := adapter.ResolveOrganizations(ctx, graph.OrganizationQuery{Name: "OCLC"}, 5); err != nil ||
		res.Status != "matched" || res.Candidates[0].Asset.ID != surv.ID {
		t.Errorf("resolving the kept name: %+v, %v", res, err)
	}

	// Undo gives the survivor its name back and removes the claim.
	if _, err := adapter.UnmergeOrganizations(ctx, rec); err != nil {
		t.Fatal(err)
	}
	if so := f.org(surv.ID); so.Name != "OCLC" || so.LegalName != "" {
		t.Errorf("the survivor after the undo: %+v", so)
	}
	if got := f.nameClaims(surv); len(got) != 0 {
		t.Errorf("name claims after the undo: %v", got)
	}

	// A duplicate with the same name adds nothing.
	surv2 := f.asset(&oamorg.Organization{ID: "oclc:s2", Name: "OCLC"})
	dup2 := f.asset(&oamorg.Organization{ID: "oclc:d2", Name: "oclc"})
	rec2, err := adapter.MergeOrganizations(ctx, surv2.ID, dup2.ID, 90)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec2.NameEdges) != 0 || len(rec2.SurvivorBefore) != 0 {
		t.Errorf("a same-name duplicate changed the names: %+v", rec2)
	}
}

// TestPersonMergeKeepsEveryName checks that a person merge shows the fuller
// name, keeps the other as an also_known_as property, and can be undone.
func TestPersonMergeKeepsEveryName(t *testing.T) {
	repo, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "people.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := mergeFixture{t: t, ctx: ctx, repo: repo}
	adapter := Adapter{Repo: repo}

	surv := f.asset(&oampeople.Person{ID: "p:surv", FullName: "J. Smith", GivenName: "J.", FamilyName: "Smith"})
	dup := f.asset(&oampeople.Person{ID: "p:dup", FullName: "James Smith", GivenName: "James", FamilyName: "Smith"})

	rec, err := adapter.MergePersons(ctx, surv.ID, dup.ID, 75)
	if err != nil {
		t.Fatal(err)
	}
	ent, err := repo.FindEntityById(ctx, surv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if p := ent.Asset.(*oampeople.Person); p.FullName != "James Smith" || p.GivenName != "James" {
		t.Errorf("the survivor after the merge: %+v", p)
	}
	if got := f.aliases(surv); len(got) != 1 || got[0] != "J. Smith" {
		t.Errorf("aliases after the merge: %v", got)
	}
	if got := f.tagValues(surv, lens.PersonNameKeyProperty); len(got) != 1 || got[0] != "smith" {
		t.Errorf("person name keys after the merge: %v", got)
	}

	if _, err := adapter.UnmergeOrganizations(ctx, rec); err != nil {
		t.Fatal(err)
	}
	if ent, err = repo.FindEntityById(ctx, surv.ID); err != nil {
		t.Fatal(err)
	}
	if p := ent.Asset.(*oampeople.Person); p.FullName != "J. Smith" || p.GivenName != "J." {
		t.Errorf("the survivor after the undo: %+v", p)
	}
	if got := f.aliases(surv); len(got) != 0 {
		t.Errorf("aliases after the undo: %v", got)
	}
	if got := f.tagValues(surv, lens.PersonNameKeyProperty); len(got) != 0 {
		t.Errorf("person name keys after the undo: %v", got)
	}
}

// The more complete name is the full one, not an acronym or a shorter form.
func TestBetterNames(t *testing.T) {
	for _, tc := range []struct {
		have, other string
		org, want   bool
	}{
		{"OCLC", "Online Computer Library Center", true, true},
		{"Online Computer Library Center", "OCLC", true, false},
		{"OWASP", "OWASP Foundation", true, true},
		{"OWASP Foundation", "OWASP Foundation Inc.", true, false},
		{"Adobe", "Microsoft Corporation", true, false},
		{"", "OWASP Foundation", true, true},
		{"J. Smith", "James Smith", false, true},
		{"Robert Smith", "Robert J. Smith", false, true},
		{"Bob Smith", "Robert Smith", false, false},
		{"James Smith", "J. Smith", false, false},
	} {
		got := betterPersonName(tc.have, tc.other)
		if tc.org {
			got = betterOrgName(tc.have, tc.other)
		}
		if got != tc.want {
			t.Errorf("%q over %q: %v, want %v", tc.other, tc.have, got, tc.want)
		}
	}
}

func mergeAndUnmerge(t *testing.T, repo repository.Repository) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := mergeFixture{t: t, ctx: ctx, repo: repo}

	surv := f.asset(&oamorg.Organization{ID: "globalsign:1", Name: "globalsign", Jurisdiction: "BE"})
	dup := f.asset(&oamorg.Organization{ID: "globalsign:2", Name: "globalsign", Jurisdiction: "NL",
		LegalName: "globalsign nv", RegistrationID: "0459134256", FoundingDate: "1996-01-01"})
	if _, err := repo.CreateEntityProperty(ctx, surv, &oamgen.SourceProperty{DataSource: "GLEIF", Confidence: 100}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.CreateEntityProperty(ctx, dup, &oamgen.SourceProperty{DataSource: "DNS-SD", Confidence: 80}); err != nil {
		t.Fatal(err)
	}

	lei := f.asset(&oamgen.Identifier{UniqueID: "lei:875500H0WKURA9XATD59", ID: "875500H0WKURA9XATD59",
		Type: oamgen.LEICode})
	name := f.asset(&oamgen.Identifier{UniqueID: "org_name:GlobalSign, Inc.", ID: "GlobalSign, Inc.",
		Type: oamgen.OrganizationName})
	cr := f.asset(&contact.ContactRecord{DiscoveredAt: "https://globalsign.example"})
	loc := f.asset(&contact.StreetAddress{Address: "Diestsevest 14 3000 Leuven BE", City: "Leuven", Country: "BE"})

	f.edge(surv, lei, "id", "GLEIF")
	f.edge(dup, lei, "id", "GLEIF")
	f.edge(dup, name, "id", "DNS-SD")
	f.edge(cr, dup, "organization", "DNS-SD")
	f.edge(dup, loc, "legal_address", "GLEIF")
	f.edge(surv, dup, "subsidiary", "GLEIF")

	adapter := Adapter{Repo: repo}
	rec, err := adapter.MergeOrganizations(ctx, surv.ID, dup.ID, 90)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := repo.FindEntityById(ctx, dup.ID); err == nil {
		t.Fatal("the duplicate still exists after the merge")
	}

	links := f.links(surv.ID)
	for _, want := range []string{"out id " + lei.ID, "out id " + name.ID, "in organization " + cr.ID,
		"out legal_address " + loc.ID} {
		e, ok := links[want]
		if !ok {
			t.Fatalf("after the merge the survivor lacks %q: %v", want, links)
		}
		if !contains(f.edgeSources(e), review.InferenceSource) {
			t.Errorf("moved edge %q lacks the %s source: %v", want, review.InferenceSource, f.edgeSources(e))
		}
	}
	if !contains(f.edgeSources(links["out id "+name.ID]), "DNS-SD") {
		t.Error("a moved edge lost its original source")
	}
	if !contains(f.entitySources(surv.ID), "DNS-SD") || !contains(f.entitySources(surv.ID), "GLEIF") {
		t.Errorf("survivor sources after the merge: %v", f.entitySources(surv.ID))
	}

	// Empty fields are filled from the duplicate; a value is never replaced.
	ent, err := repo.FindEntityById(ctx, surv.ID)
	if err != nil {
		t.Fatal(err)
	}
	so := ent.Asset.(*oamorg.Organization)
	if so.LegalName != "globalsign nv" || so.RegistrationID != "0459134256" || so.Jurisdiction != "BE" {
		t.Errorf("survivor after the merge: %+v", so)
	}
	for _, field := range []string{"legal_name", "registration_id", "founding_date"} {
		if !contains(rec.FilledFields, field) {
			t.Errorf("filled fields %v lack %s", rec.FilledFields, field)
		}
	}
	if contains(rec.FilledFields, "jurisdiction") {
		t.Error("the survivor's jurisdiction was replaced")
	}

	var skipped int
	for _, m := range rec.Edges {
		if m.Skipped != "" {
			skipped++
		}
	}
	if skipped != 1 {
		t.Errorf("want the edge between the organizations skipped, got %d skipped", skipped)
	}

	// Another source records a moved relationship after the merge: undoing
	// the merge must keep it.
	if _, err := repo.CreateEdgeProperty(ctx, links["in organization "+cr.ID],
		&oamgen.SourceProperty{DataSource: "RDAP", Confidence: 100}); err != nil {
		t.Fatal(err)
	}

	res, err := adapter.UnmergeOrganizations(ctx, rec)
	if err != nil {
		t.Fatal(err)
	}
	restored := res.RestoredID
	if len(res.KeptFields) != 0 {
		t.Errorf("undo kept filled fields %v", res.KeptFields)
	}

	// The fields the merge filled are empty again; the survivor's own value
	// is kept.
	sent, err := repo.FindEntityById(ctx, surv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if so := sent.Asset.(*oamorg.Organization); so.LegalName != "" || so.RegistrationID != "" ||
		so.FoundingDate != "" || so.Jurisdiction != "BE" {
		t.Errorf("survivor after undo: %+v", so)
	}

	links = f.links(surv.ID)
	if _, ok := links["out id "+name.ID]; ok {
		t.Error("undo left the moved name claim on the survivor")
	}
	if _, ok := links["out legal_address "+loc.ID]; ok {
		t.Error("undo left the moved address on the survivor")
	}
	if e, ok := links["out id "+lei.ID]; !ok {
		t.Error("undo removed the survivor's own LEI edge")
	} else if contains(f.edgeSources(e), review.InferenceSource) {
		t.Error("undo left the amass-ai source on the survivor's own edge")
	}
	if e, ok := links["in organization "+cr.ID]; !ok {
		t.Error("undo deleted a relationship another source recorded after the merge")
	} else if contains(f.edgeSources(e), review.InferenceSource) || !contains(f.edgeSources(e), "RDAP") {
		t.Errorf("relationship recorded since the merge has sources %v", f.edgeSources(e))
	}
	if contains(f.entitySources(surv.ID), "DNS-SD") || !contains(f.entitySources(surv.ID), "GLEIF") {
		t.Errorf("survivor sources after undo: %v", f.entitySources(surv.ID))
	}

	back := f.links(restored)
	for _, want := range []string{"out id " + lei.ID, "out id " + name.ID, "in organization " + cr.ID,
		"out legal_address " + loc.ID, "in subsidiary " + surv.ID} {
		e, ok := back[want]
		if !ok {
			t.Fatalf("the restored organization lacks %q: %v", want, back)
		}
		if contains(f.edgeSources(e), review.InferenceSource) {
			t.Errorf("restored edge %q carries the %s source", want, review.InferenceSource)
		}
	}
	if !contains(f.entitySources(restored), "DNS-SD") {
		t.Errorf("restored organization sources: %v", f.entitySources(restored))
	}

	ent, err = repo.FindEntityById(ctx, restored)
	if err != nil {
		t.Fatal(err)
	}
	if o, ok := ent.Asset.(*oamorg.Organization); !ok || o.ID != "globalsign:2" || o.Jurisdiction != "NL" {
		t.Errorf("restored asset %+v", ent.Asset)
	}

	if _, err := adapter.MergeOrganizations(ctx, surv.ID, surv.ID, 90); err == nil {
		t.Error("an organization was merged into itself")
	}
	if _, err := adapter.MergeOrganizations(ctx, surv.ID, lei.ID, 90); err == nil {
		t.Error("an identifier was merged into an organization")
	}
}
