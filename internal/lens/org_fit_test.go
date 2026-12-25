// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// The names and the evidence order the answers a person is offered: a
// department and a foundation are not taken for the organization itself.
func TestBestFit(t *testing.T) {
	site := []string{"shared_official_website", "shared_location"}
	for _, tt := range []struct {
		subject, other string
		signals        []string
		want           Fit
	}{
		{"Utica College", "Utica University", site, FitSame},
		{"UTICA UNIVERSITY", "Utica University", nil, FitSame},
		{"SUNY Institute of Technology", "SUNY Polytechnic Institute", site, FitSame},
		{"NY State - Utica University", "Utica University", nil, FitSame},
		{"Utica University Library", "Utica University", nil, FitPart},
		{"Utica School of Health Sciences", "Utica University", site, FitPart},
		{"Science and Technology Building", "Utica University", site, FitPart},
		{"Welcome Desk", "Utica University", site, FitPart},
		{"SUNY Polytechnic Institute", "State University of New York", nil, FitPart},
		{"State University of New York", "SUNY Polytechnic Institute", nil, FitHasPart},
		{"Acme Robotics", "Acme", nil, FitPart},
		{"Utica University Foundation", "Utica University", site, FitAffiliate},
		{"Auxiliary Services Corporation", "Utica University", site, FitAffiliate},
		{"Utica University", "Utica Alumni Association", nil, FitAffiliate},
		// the foundation is the organization itself here
		{"OWASP Foundation", "OWASP", nil, FitSame},
		// a registry identifier names one legal entity
		{"Acme Labs", "Acme", []string{"shared_registry_identifier"}, FitSame},
		{"Welcome Desk", "Utica University", nil, ""},
	} {
		if got := BestFit(tt.subject, tt.other, tt.signals); got != tt.want {
			t.Errorf("BestFit(%q, %q) = %q, want %q", tt.subject, tt.other, got, tt.want)
		}
	}
}

// Every answer but same is a relation the model holds, and the relation
// gives the answer back.
func TestFitRelations(t *testing.T) {
	for _, f := range Fits {
		label, fromOther := f.Relation()
		if f == FitSame {
			if label != "" {
				t.Errorf("same is recorded as %s", label)
			}
			continue
		}
		if _, ok := graph.ModelMeaning("Organization", label, "SimpleRelation", "Organization"); !ok {
			t.Errorf("the model has no %s between organizations", label)
		}
		if fromOther && FitOfRelation(label) != f {
			t.Errorf("%s records %s, which reads as %s", label, f, FitOfRelation(label))
		}
	}
	if slices.Contains(corporateLabels(), "affiliate") {
		t.Error("an affiliate is taken for a part of the corporate group")
	}
}

// campusGraph has a university with its site and address, and the
// organizations a map places on its campus.
func campusGraph() graphtest.PlannedGraph {
	g := graphtest.FakeGraph{Assets: map[string]graph.Asset{}}
	addWebsite(&g, "uni", "Utica University", "utica.edu")
	addWebsite(&g, "bank", "Example Bank", "bank.example")
	g.Assets["campus"] = graph.Asset{ID: "campus", Type: "StreetAddress", Key: "1 Campus Rd",
		Content: map[string]any{"address": "1 Campus Rd, Utica"}}
	link := func(from, label, to string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to, Label: label,
			Type: "SimpleRelation"})
	}
	link("uni", "street_address", "campus")
	for id, o := range map[string]struct {
		name, host, path string
		there            bool
	}{
		"library":    {"Campus Library", "www.utica.edu", "/library", true},
		"arts":       {"Utica University Arts", "arts.utica.edu", "/", false},
		"foundation": {"University Foundation", "utica.edu", "/giving", true},
		// a partner with a page of its own there, and nothing else in common
		"partner": {"Example Caterers", "utica.edu", "/dining", false},
		"branch":  {"Example Bank Branch", "bank.example", "/utica", true},
	} {
		g.Assets[id] = graph.Asset{ID: id, Type: "Organization", Key: o.name, Content: map[string]any{"name": o.name}}
		u := "https://" + o.host + o.path
		g.Assets[u] = graph.Asset{ID: u, Type: "URL", Key: u,
			Content: map[string]any{"url": u, "host": o.host, "path": o.path}}
		link(id, "website", u)
		if o.there {
			link(id, "street_address", "campus")
		}
	}
	return graphtest.PlannedGraph{FakeGraph: g}
}

// An organization whose website is part of another's, at its address or
// named after it, is asked about; a page alone is not enough, and a pair
// already related is known.
func TestFindWebsiteUnits(t *testing.T) {
	g := campusGraph()
	ids := []string{"library", "arts", "foundation", "partner", "branch", "uni", "bank"}
	found, err := FindWebsiteUnits(context.Background(), g, ids)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]WebsiteUnit{}
	for _, f := range found {
		got[f.Unit.ID] = f
	}
	if len(got) != 4 || got["library"].Parent.ID != "uni" || got["library"].Fit != FitPart ||
		got["arts"].Signals[1] != "named after it" || got["foundation"].Fit != FitAffiliate ||
		got["branch"].Parent.ID != "bank" {
		t.Errorf("found = %+v", got)
	}
	if w := got["library"].Witness; len(w) != 1 || w[0].Label != "website" {
		t.Errorf("witness = %+v", w)
	}

	g.Links = append(g.Links, graph.Relation{ID: "known", FromID: "uni", ToID: "library", Label: "affiliate",
		Type: "SimpleRelation"})
	if found, _ = FindWebsiteUnits(context.Background(), g, []string{"library"}); len(found) != 0 {
		t.Errorf("a pair already related is found: %+v", found)
	}
}

// An organization's details give its other names and the organizations it
// is recorded as related to, each way.
func TestRelatedOrganizationsOf(t *testing.T) {
	g := campusGraph()
	name := func(id, value string) {
		g.Assets[id] = graph.Asset{ID: id, Type: "Identifier", Key: "org_name:" + value,
			Content: map[string]any{"id_type": "org_name", "id": value}}
		g.Links = append(g.Links, graph.Relation{ID: "id-" + id, FromID: "uni", ToID: id, Label: "id"})
	}
	name("n1", "utica college")
	name("n2", "Utica College")
	name("n3", "UTICA UNIVERSITY")
	for _, l := range [][3]string{{"uni", "org_unit", "library"}, {"uni", "org_unit", "arts"}, {"bank", "org_unit", "uni"},
		{"foundation", "affiliate", "uni"}, {"uni", "affiliate", "partner"}, {"uni", "subsidiary", "branch"}} {
		g.Links = append(g.Links, graph.Relation{ID: l[0] + l[1] + l[2], FromID: l[0], Label: l[1], ToID: l[2]})
	}

	r := RelatedOrganizationsOf(context.Background(), g, g.Assets["uni"])
	if !slices.Equal(r.Names, []string{"Utica College"}) {
		t.Errorf("names = %q", r.Names)
	}
	var said []string
	for _, group := range r.Groups {
		for _, o := range group.Organizations {
			said = append(said, string(group.Fit)+" "+o.ID)
		}
	}
	if !slices.Equal(said, []string{"part bank", "has_part library", "has_part arts", "has_subsidiary branch",
		"affiliate partner", "affiliate foundation"}) {
		t.Errorf("related = %q", said)
	}
	if RelatedOrganizationsOf(context.Background(), g, g.Assets["campus"]) != nil {
		t.Error("an address has related organizations")
	}
}
