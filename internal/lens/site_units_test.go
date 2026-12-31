// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v6/internal/fingerprint"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v6/internal/semantics"
)

// A title gives the one part of the organization it names, beside the
// organization or alone, and nothing when that is not certain.
func TestUnitInTitle(t *testing.T) {
	names := []string{"Utica State University", "University at Utica"}
	for title, want := range map[string]string{
		"University Libraries - University at Utica":                 "University Libraries",
		"Utica State University | School of Business":                "School of Business",
		"Home | Facilities Office | Utica State University":          "Facilities Office",
		"Libraries – UUtica":                                         "Libraries",
		"University Libraries: Utica State University":               "University Libraries",
		"University Libraries":                                       "University Libraries",
		"ITS | University at Utica":                                  "ITS",
		"The University and Its History | University at Utica":       "",
		"University at Utica":                                        "",
		"Welcome - University at Utica":                              "",
		"University Libraries - Example Vendor":                      "",
		"Access Office - University Libraries - University at Utica": "",
		"Alumni Office Foundation - University at Utica":             "",
		"": "",
	} {
		if got := unitInTitle(title, names, "utica.example"); got != want {
			t.Errorf("unitInTitle(%q) = %q, want %q", title, got, want)
		}
	}
	if got := unitInTitle("Example Office Supply", []string{"Example Office Supply Inc"}, "acme.example"); got != "" {
		t.Errorf("the organization's name gave the part %q", got)
	}
}

// siteFixture is documentRelationFixture with a library's site below
// owasp.org, whose org chart names a unit and neither the library nor
// OWASP, and a page of titled documents on the main site.
func siteFixture() docGraph {
	g := documentRelationFixture()
	page := func(id, host, url string) {
		g.Assets[id] = graph.Asset{ID: id, Type: "URL", Key: url, Content: map[string]any{"url": url}}
		g.Links = append(g.Links, graph.Relation{ID: id + "-domain", FromID: id, ToID: host, Label: "domain",
			Type: "SimpleRelation"})
	}
	file := func(id, url, typ string) {
		g.Assets[id+"-file"] = graph.Asset{ID: id + "-file", Type: "File", Key: url, Content: map[string]any{"url": url,
			"type": typ}}
		g.Links = append(g.Links, graph.Relation{ID: id + "-file", FromID: id, ToID: id + "-file", Label: "file",
			Type: "SimpleRelation"})
	}
	unit := func(id, name string) {
		g.EvidenceByID[id+"-file"] = append(g.EvidenceByID[id+"-file"], graphtest.SimpleProp(propDocStatement,
			`{"kind":"relation","subject":"`+name+`","subject_type":"Organization","predicate":"unit_of","object":"`+
				DocumentPublisher+`","object_type":"Organization","sha256":"`+id+`"}`))
	}

	g.Assets["library.owasp.org"] = graph.Asset{ID: "library.owasp.org", Type: "FQDN", Key: "library.owasp.org",
		Content: map[string]any{"name": "library.owasp.org"}}
	g.Links = append(g.Links, graph.Relation{ID: "lib-node", FromID: "owasp.org", ToID: "library.owasp.org",
		Label: "node", Type: "SimpleRelation"})
	page("lib-home", "library.owasp.org", "https://library.owasp.org/")
	g.Assets["lib-title"] = graph.Asset{ID: "lib-title", Type: "Identifier", Key: "http_title:lib", Content: map[string]any{
		"id_type": fingerprint.Title, "id": "Community Libraries - OWASP Foundation"}}
	g.Links = append(g.Links, graph.Relation{ID: "lib-fp", FromID: "lib-home", ToID: "lib-title", Label: "fingerprint",
		Type: "SimpleRelation"})
	page("lib-chart", "library.owasp.org", "https://library.owasp.org/files/2025/chart.pdf")
	file("lib-chart", "https://library.owasp.org/files/2025/chart.pdf", "application/pdf")
	unit("lib-chart", "Access Services")

	page("events-home", "www.owasp.org", "https://www.owasp.org/events/")
	file("events-home", "https://www.owasp.org/events/", "text/html")
	g.EvidenceByID["events-home-file"] = []graph.Evidence{graphtest.SimpleProp(semantics.PageTitleProperty,
		"Office of Events | OWASP")}
	page("events-chart", "www.owasp.org", "https://www.owasp.org/events/files/staff.pdf")
	file("events-chart", "https://www.owasp.org/events/files/staff.pdf", "application/pdf")
	unit("events-chart", "Volunteer Desk")
	return g
}

func siteCandidates(t *testing.T, g docGraph) map[string]RelationCandidate {
	t.Helper()
	r, err := FindDocumentRelations(context.Background(), g, graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]RelationCandidate{}
	for _, c := range r.Candidates {
		if c.NewTo != nil {
			out[c.NewTo.Name] = c
		} else {
			out[c.To] = c
		}
	}
	return out
}

// A unit a document names is proposed under the part of the organization
// whose site or pages the document is on, by the page's title.
func TestUnitsOfASite(t *testing.T) {
	got := siteCandidates(t, siteFixture())
	c := got["Access Services"]
	if c.FromID != "owasp" || c.Under == nil || c.Under.ID != "" || c.Under.Name != "Community Libraries" ||
		c.Under.Key != "OWASP Foundation / Community Libraries" ||
		c.NewTo == nil || c.NewTo.Key != "OWASP Foundation / Community Libraries / Access Services" ||
		c.Site != "library.owasp.org" {
		t.Fatalf("access services %+v under %+v, new %+v", c, c.Under, c.NewTo)
	}
	if !strings.Contains(strings.Join(c.Signals, " "), `titled "Community Libraries - OWASP Foundation"`) {
		t.Errorf("signals %v do not say what named the part", c.Signals)
	}
	if text := FormatRelationReport(RelationReport{Candidates: []RelationCandidate{c}}); !strings.Contains(text,
		"Community Libraries (part of OWASP Foundation) --org_unit--> Access Services") {
		t.Errorf("reported as %q", text)
	}
	if c := got["Volunteer Desk"]; c.Under == nil || c.Under.Name != "Office of Events" || c.Site != "www.owasp.org" {
		t.Errorf("volunteer desk %+v under %+v", c, c.Under)
	}
	if c := got["Nowhere Institute"]; c.Under != nil || c.NewTo.Key != "OWASP Foundation / Nowhere Institute" {
		t.Errorf("a document on no part's pages was placed under one: %+v", c.Under)
	}
}

// A part that is stored is the parent itself, whatever case its name is
// written in, and a unit already stored under it or under the organization
// is not proposed again.
func TestUnitsOfAStoredSite(t *testing.T) {
	g := siteFixture()
	org := func(id, name, parent string) {
		g.Assets[id] = graph.Asset{ID: id, Type: "Organization", Key: name, Content: map[string]any{"name": name}}
		g.Links = append(g.Links, graph.Relation{ID: parent + "-" + id, FromID: parent, ToID: id, Label: "org_unit",
			Type: "SimpleRelation"})
	}
	org("libraries", "COMMUNITY LIBRARIES", "owasp")
	c := siteCandidates(t, g)["Access Services"]
	if c.Under == nil || c.Under.ID != "libraries" || c.NewTo.Key != "COMMUNITY LIBRARIES / Access Services" {
		t.Fatalf("under %+v, new %+v", c.Under, c.NewTo)
	}

	for _, parent := range []string{"libraries", "owasp"} {
		g := siteFixture()
		g.Assets["libraries"] = graph.Asset{ID: "libraries", Type: "Organization", Key: "Community Libraries",
			Content: map[string]any{"name": "Community Libraries"}}
		g.Links = append(g.Links, graph.Relation{ID: "o-l", FromID: "owasp", ToID: "libraries", Label: "org_unit",
			Type: "SimpleRelation"}, graph.Relation{ID: "p-a", FromID: parent, ToID: "access", Label: "org_unit",
			Type: "SimpleRelation"})
		g.Assets["access"] = graph.Asset{ID: "access", Type: "Organization", Key: "Access", Content: map[string]any{
			"name": "ACCESS SERVICES"}}
		if c, ok := siteCandidates(t, g)["Access Services"]; ok {
			t.Errorf("a unit stored under %s was proposed again: %+v", parent, c)
		}
	}
}

// A document that names the part itself puts it under the organization, and
// one that names the part as the parent says the same as the site does.
func TestUnitsOfASiteByName(t *testing.T) {
	g := siteFixture()
	for _, s := range []string{`"subject":"Community Libraries","object":"` + DocumentPublisher + `"`,
		`"subject":"Special Collections","object":"community  libraries"`} {
		g.EvidenceByID["lib-chart-file"] = append(g.EvidenceByID["lib-chart-file"], graphtest.SimpleProp(propDocStatement,
			`{"kind":"relation","subject_type":"Organization","predicate":"unit_of","object_type":"Organization",`+s+`}`))
	}
	got := siteCandidates(t, g)
	if c := got["Community Libraries"]; c.NewTo == nil || c.Under != nil ||
		c.NewTo.Key != "OWASP Foundation / Community Libraries" {
		t.Errorf("the part itself %+v under %+v", c, c.Under)
	}
	if c := got["Special Collections"]; c.Under == nil || c.Under.Name != "Community Libraries" {
		t.Errorf("a unit of the part by name %+v", c)
	}
}
