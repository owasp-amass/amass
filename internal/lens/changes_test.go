// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/graphtest"
)

func day(m time.Month, d int) time.Time { return time.Date(2026, m, d, 0, 0, 0, 0, time.UTC) }

// changesFixture dates the vendor fixture: everything stored in January and
// seen again on 10 November, except a name and an address record first
// stored in November and an address and its record last seen in September.
func changesFixture() graphtest.VendorGraph {
	g := graphtest.VendorFixture()
	for id, a := range g.Assets {
		a.CreatedAt, a.LastSeen = day(time.January, 5), day(time.November, 10)
		g.Assets[id] = a
	}
	for i := range g.Links {
		g.Links[i].CreatedAt, g.Links[i].LastSeen = day(time.January, 5), day(time.November, 10)
	}

	portal := g.Assets["portal.owasp.org"]
	portal.CreatedAt = day(time.November, 5)
	g.Assets["portal.owasp.org"] = portal
	ip := g.Assets["ip-own"]
	ip.LastSeen = day(time.September, 1)
	g.Assets["ip-own"] = ip
	for i, e := range g.Links {
		switch {
		case e.FromID == "www.owasp.org" && e.ToID == "ip-cdn":
			g.Links[i].CreatedAt = day(time.November, 6)
		case e.FromID == "nb-own" && e.ToID == "ip-own":
			g.Links[i].LastSeen = day(time.September, 1)
		}
	}

	return g
}

func TestFindChanges(t *testing.T) {
	g := changesFixture()
	r, err := FindChanges(context.Background(), g, graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		g.Assets["owasp.org"], day(time.November, 1), LensLimits{})
	if err != nil {
		t.Fatal(err)
	}

	find := func(groups []ChangeGroup, key, example string) bool {
		for _, c := range groups {
			if c.Key == key && strings.Contains(strings.Join(c.Examples, "|"), example) {
				return true
			}
		}
		return false
	}
	if !find(r.NewAssets, "FQDN", "portal.owasp.org") || len(r.NewAssets) != 1 {
		t.Errorf("new assets = %+v", r.NewAssets)
	}
	if !find(r.NewRelations, "dns", "www.owasp.org --dns_record--> 151.101.1.1") {
		t.Errorf("new relations = %+v", r.NewRelations)
	}
	if !find(r.QuietAssets, "IPAddress", "203.0.113.11") {
		t.Errorf("quiet assets = %+v", r.QuietAssets)
	}
	if !find(r.QuietRelations, "network", "203.0.113.0/24 --contains--> 203.0.113.11") {
		t.Errorf("quiet relations = %+v", r.QuietRelations)
	}

	text := FormatChangesReport(r)
	for _, w := range []string{"since 2026-11-01", "New assets, by type", "not seen again since then",
		"not proven removed", "New relations, by what they are for"} {
		if !strings.Contains(text, w) {
			t.Errorf("report lacks %q:\n%s", w, text)
		}
	}
}

// When no enumeration has seen the subject since the time, nothing is
// called quiet.
func TestFindChangesWithoutALaterEnumeration(t *testing.T) {
	g := changesFixture()
	r, err := FindChanges(context.Background(), g, graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		g.Assets["owasp.org"], day(time.November, 12), LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.QuietAssets)+len(r.QuietRelations) != 0 ||
		!strings.Contains(FormatChangesReport(r), "It has not been enumerated since") {
		t.Errorf("quiet without a later enumeration: %+v", r)
	}
}

func TestDefaultChangesWindow(t *testing.T) {
	defer func(f func() time.Time) { changesNow = f }(changesNow)
	changesNow = func() time.Time { return day(time.November, 14) }
	if got := DefaultChangesSince(); !got.Equal(day(time.October, 15)) {
		t.Errorf("default window starts %s", got)
	}
}

// runGraph records collection runs beside the fixture.
type runGraph struct {
	graphtest.VendorGraph
	runs []graph.CollectionRun
}

func (r runGraph) CollectionRuns(_ context.Context, since time.Time, limit int) ([]graph.CollectionRun, error) {
	var out []graph.CollectionRun
	for _, run := range r.runs {
		if since.IsZero() || !run.StartedAt.Before(since) {
			out = append(out, run)
		}
	}

	return out[:min(limit, len(out))], nil
}

// A finished run that covered the subject decides what is quiet: what it
// did not see, with no margin.
func TestFindChangesComparesWithTheLatestRun(t *testing.T) {
	g := changesFixture()
	// last seen on 10 November, before a run on the 12th that saw only the
	// name and its owners
	for id, a := range g.Assets {
		if id == "owasp.org" {
			a.LastSeen = day(time.November, 12).Add(time.Hour)
			g.Assets[id] = a
		}
	}

	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	scope := []graph.RunTarget{{Type: "FQDN", Key: "owasp.org"}}
	rg := runGraph{VendorGraph: g, runs: []graph.CollectionRun{
		{ID: "running", Tool: "amass", Status: "running", StartedAt: day(time.November, 14), Scope: scope},
		{ID: "other", Tool: "amass", Status: graph.RunFinished, StartedAt: day(time.November, 13),
			Scope: []graph.RunTarget{{Type: "FQDN", Key: "example.org"}}},
		{ID: "latest", Tool: "amass", ExternalID: "session-9", Status: graph.RunFinished,
			StartedAt: day(time.November, 12), Scope: scope},
	}}

	r, err := FindChanges(context.Background(), rg, catalog, g.Assets["owasp.org"], day(time.November,
		1), LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Run == nil || r.Run.ID != "latest" {
		t.Fatalf("compared with run %+v, want the latest finished run that covered owasp.org", r.Run)
	}

	quiet := 0
	for _, c := range r.QuietAssets {
		quiet += c.Count
	}
	if quiet < 2 {
		t.Errorf("assets last seen before the run should be quiet: %+v", r.QuietAssets)
	}

	text := FormatChangesReport(r)
	if !strings.Contains(text, "the latest enumeration of it, which amass started 2026-11-12") ||
		!strings.Contains(text, "session-9") || !strings.Contains(text, "Assets it did not see again") {
		t.Errorf("report does not name the run:\n%s", text)
	}

	// without runs the same data falls back to the subject's last-seen time
	plain, err := FindChanges(context.Background(), g, catalog, g.Assets["owasp.org"], day(time.November, 1),
		LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if plain.Run != nil {
		t.Errorf("a graph without runs named a run: %+v", plain.Run)
	}

	// a run of a name under the scope's domain covers it
	if !runCovers(graph.RunTarget{Type: "FQDN", Key: "owasp.org"}, graph.Asset{Type: "FQDN", Key: "www.owasp.org",
		Content: map[string]any{"name": "www.owasp.org"}}) {
		t.Error("a run of owasp.org should cover www.owasp.org")
	}
	if runCovers(graph.RunTarget{Type: "FQDN", Key: "owasp.org"}, graph.Asset{Type: "FQDN", Key: "notowasp.org",
		Content: map[string]any{"name": "notowasp.org"}}) {
		t.Error("a run of owasp.org should not cover notowasp.org")
	}
}

// A crawled page whose answer changed since the lens's time is reported by
// what changed (hardening lost, software); one whose answer changed before
// it is not.
func TestFindChangesAnswers(t *testing.T) {
	g := changesFixture()
	page := func(id, raw, host string) {
		g.Assets[id] = graph.Asset{ID: id, Type: "URL", Key: raw, Content: map[string]any{"url": raw},
			CreatedAt: day(time.January, 5), LastSeen: day(time.November, 10)}
		g.Links = append(g.Links, graph.Relation{ID: "domain-" + id, FromID: id, ToID: host, Label: "domain",
			Type: "SimpleRelation", CreatedAt: day(time.January, 5), LastSeen: day(time.November, 10)})
	}
	answer := func(status int, headers map[string][]string, first, last time.Time) graph.Evidence {
		return graph.Evidence{Kind: httpResponseKind, CreatedAt: first, LastSeen: last,
			Property: map[string]any{"property_name": "http_response", "status_code": status, "headers": headers}}
	}
	hardened := map[string][]string{"Strict-Transport-Security": {"max-age=31536000"},
		"Content-Security-Policy": {"default-src 'self'"}, "X-Content-Type-Options": {"nosniff"},
		"X-Frame-Options": {"DENY"}, "Server": {"nginx/1.18.0"}}
	dropped := map[string][]string{"Strict-Transport-Security": {"max-age=31536000"},
		"X-Content-Type-Options": {"nosniff"}, "X-Frame-Options": {"DENY"}, "Server": {"nginx/1.24.0"}}
	page("url-home", "https://www.owasp.org/", "www.owasp.org")
	page("url-old", "https://www.owasp.org/old", "www.owasp.org")
	g.EvidenceByID = map[string][]graph.Evidence{
		"url-home": {answer(200, dropped, day(time.November, 6), day(time.November, 10)),
			answer(200, hardened, day(time.January, 5), day(time.October, 1))},
		"url-old": {answer(200, hardened, day(time.January, 5), day(time.March, 1)),
			answer(404, nil, day(time.March, 2), day(time.November, 10))},
	}

	r, err := FindChanges(context.Background(), g, graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		g.Assets["owasp.org"], day(time.November, 1), LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Answers) != 1 {
		t.Fatalf("answers %+v", r.Answers)
	}
	c := r.Answers[0]
	if c.URL != "https://www.owasp.org/" || !c.At.Equal(day(time.November, 6)) || c.Status != "" ||
		len(c.Lost) != 1 || c.Lost[0] != "Content-Security-Policy" || len(c.Gained) != 0 ||
		len(c.SoftwareBefore) == 0 || len(c.SoftwareAfter) == 0 {
		t.Errorf("change %+v", c)
	}
	text := r.Text()
	if !strings.Contains(text, "2026-11-06 https://www.owasp.org/: lost Content-Security-Policy; software ") {
		t.Errorf("report:\n%s", text)
	}
	if !strings.Contains(strings.Join(r.Facts(), "\n"), "answer_lost_hardening https://www.owasp.org/ "+
		"Content-Security-Policy") {
		t.Errorf("facts %v", r.Facts())
	}
}
