// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// Asked to, the lens keeps every change it counts, and without being asked
// keeps none; the records name each changed asset and relation.
func TestChangesKeptAndExported(t *testing.T) {
	g := changesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	since := day(time.November, 1)

	plain, err := FindChanges(context.Background(), g, catalog, g.Assets["owasp.org"], since, LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if plain.All != nil {
		t.Fatalf("the lens kept %d changes it was not asked for", len(plain.All))
	}

	r, err := FindChanges(WithEveryChange(context.Background()), g, catalog, g.Assets["owasp.org"], since, LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, groups := range [][]ChangeGroup{r.NewAssets, r.NewRelations, r.QuietAssets, r.QuietRelations} {
		for _, group := range groups {
			total += group.Count
		}
	}
	if total == 0 || len(r.All) != total {
		t.Fatalf("kept %d changes, and the groups count %d", len(r.All), total)
	}

	at := time.Date(2026, 11, 12, 1, 0, 0, 0, time.FixedZone("EST", -5*3600))
	records := r.ExportChanges(at)
	if len(records) != total {
		t.Fatalf("%d records for %d changes", len(records), total)
	}
	var newName, quietRelation bool
	for _, rec := range records {
		if rec.Schema != export.ChangeSchema || rec.Time != "2026-11-12T06:00:00Z" || rec.Subject != "owasp.org" ||
			rec.Since != "2026-11-01T00:00:00Z" || rec.Asset == "" || rec.Type == "" {
			t.Errorf("record %+v", rec)
		}
		if rec.Change == export.ChangeNew && rec.Object == export.ObjectAsset && rec.Asset == "portal.owasp.org" {
			newName = rec.FirstStored == "2026-11-05T00:00:00Z" && rec.AssetID != "" && rec.Relation == ""
		}
		if rec.Change == export.ChangeQuiet && rec.Object == export.ObjectRelation && rec.ToID == "ip-own" {
			quietRelation = rec.Relation != "" && rec.LastSeen == "2026-09-01T00:00:00Z" && rec.ToType != ""
		}
	}
	if !newName || !quietRelation {
		t.Errorf("the new name (%v) or the quiet relation (%v) is not as stored: %+v", newName, quietRelation, records)
	}
}

// People and their mail addresses are counted in one record for each kind
// and group, never named; a page that answers differently is a record.
func TestExportChangesCountsPeople(t *testing.T) {
	person := func(id string) graph.Asset {
		return graph.Asset{ID: id, Type: "Person", Content: map[string]any{"full_name": "Pat Example " + id}}
	}
	mail := graph.Asset{ID: "m", Type: "Identifier", Content: map[string]any{"id_type": "email",
		"unique_id": "email:pat@acme.example"}}
	org := graph.Asset{ID: "o", Type: "Organization", Content: map[string]any{"name": "Acme Example"}}
	host := graph.Asset{ID: "h", Type: "FQDN", Content: map[string]any{"name": "www.acme.example"}}
	r := ChangesReport{Root: org, Since: day(time.November, 1),
		Run: &graph.CollectionRun{ID: "run-1", Tool: "amass", ExternalID: "session-1"},
		All: []Change{
			{Kind: ChangeNewAssets, Key: "Person", Asset: person("1")},
			{Kind: ChangeNewAssets, Key: "Person", Asset: person("2")},
			{Kind: ChangeNewAssets, Key: "Identifier", Asset: mail},
			{Kind: ChangeNewRelations, Key: "member", Asset: org, To: person("1"), Label: "member"},
			{Kind: ChangeQuietAssets, Key: "FQDN", Asset: host, LastSeen: day(time.September, 1)},
		},
		Answers: []AnswerChange{{URL: "https://www.acme.example/", At: day(time.November, 3), Status: "200 -> 301",
			Lost: []string{"Content-Security-Policy"}}}}

	records := r.ExportChanges(day(time.November, 12))
	if len(records) != 5 {
		t.Fatalf("%d records: %+v", len(records), records)
	}
	for _, rec := range records {
		if strings.Contains(rec.Asset+rec.To+rec.Detail, "Pat") || strings.Contains(rec.Asset+rec.To, "@") {
			t.Errorf("a person is named: %+v", rec)
		}
	}
	if q := records[0]; q.Asset != "www.acme.example" || q.Change != export.ChangeQuiet ||
		q.ComparedWith != "amass session-1" || q.LastSeen != "2026-09-01T00:00:00Z" {
		t.Errorf("the quiet name: %+v", q)
	}
	if p := records[1]; p.Type != "Person" || p.Asset != "" || !strings.HasPrefix(p.Detail, "2 of people") ||
		p.Change != export.ChangeNew || p.Object != export.ObjectAsset {
		t.Errorf("the people: %+v", p)
	}
	if m := records[3]; m.Object != export.ObjectRelation || m.Type != "member" || !strings.HasPrefix(m.Detail, "1 of") {
		t.Errorf("the relation to a person: %+v", m)
	}
	if a := records[4]; a.Change != export.ChangeAnswer || a.Object != export.ObjectPage ||
		a.Asset != "https://www.acme.example/" || a.Detail != "status 200 -> 301; lost Content-Security-Policy" ||
		a.FirstStored != "2026-11-03T00:00:00Z" {
		t.Errorf("the page: %+v", a)
	}
}
