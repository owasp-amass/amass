// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// A domain the organization's homepage links to is a candidate only when
// its label carries the own domain's label, and never when it is the
// organization's own, a shared platform's or a hosting domain's.
func TestHomepageLinkPivot(t *testing.T) {
	fg := graphtest.FakeGraph{Assets: map[string]graph.Asset{}}
	add := func(id, typ string, content map[string]any) {
		fg.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: content}
	}
	link := func(from, label, to string) {
		fg.Links = append(fg.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: "SimpleRelation"})
	}
	page := func(id, raw, host string) {
		add(id, "URL", map[string]any{"url": raw, "host": host})
	}

	add("example.com", "FQDN", map[string]any{"name": "example.com"})
	page("home", "https://example.com/", "example.com")
	add("f1", "File", map[string]any{"url": "https://example.com/"})
	link("home", "file", "f1")
	for _, l := range []struct{ id, raw, host string }{
		{"athletics", "https://exampleathletics.com/", "exampleathletics.com"},
		{"sponsor", "https://acme.com/", "acme.com"},
		{"own", "https://www.example.com/news", "www.example.com"},
		{"hosted", "https://example.github.io/", "example.github.io"},
	} {
		page(l.id, l.raw, l.host)
		link("f1", "contains", l.id)
	}

	got := map[string]string{}
	homepageLinkPivot(context.Background(), namedGraph{fg}, []string{"example.com"}, []string{"example.com"},
		func(apex, signal, _ string, w ...graph.WitnessEdge) {
			if len(w) != 2 || w[0].Label != "file" || w[1].Label != "contains" {
				t.Errorf("%s witness %+v", apex, w)
			}
			got[apex] = signal
		})
	if len(got) != 1 || got["exampleathletics.com"] != SigHomepageLinkNamed {
		t.Errorf("candidates = %v, want exampleathletics.com alone", got)
	}
	if _, strong := HorizontalScore([]string{SigHomepageLinkNamed}, nil); strong {
		t.Error("a homepage link alone is strong")
	}
}

// A domain named after the organization that three of its pages link to is
// a candidate; one that two pages link to, or that is not named after it,
// is not.
func TestSiteLinkPivot(t *testing.T) {
	fg := graphtest.FakeGraph{Assets: map[string]graph.Asset{}}
	add := func(id, typ string, content map[string]any) {
		fg.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: content}
	}
	link := func(from, label, to string) {
		fg.Links = append(fg.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: "SimpleRelation"})
	}
	target := func(id, raw, host string) {
		add(id, "URL", map[string]any{"url": raw, "host": host})
	}

	add("example.com", "FQDN", map[string]any{"name": "example.com"})
	add("www.example.com", "FQDN", map[string]any{"name": "www.example.com"})
	link("example.com", "node", "www.example.com")
	target("athletics", "https://exampleathletics.com/", "exampleathletics.com")
	target("alumni", "https://examplealumni.org/", "examplealumni.org")
	target("sponsor", "https://acme.com/", "acme.com")
	for i, p := range []string{"p1", "p2", "p3"} {
		target(p, "https://www.example.com/"+p, "www.example.com")
		link(p, "domain", "www.example.com")
		f := "f-" + p
		add(f, "File", map[string]any{"url": "https://www.example.com/" + p})
		link(p, "file", f)
		link(f, "contains", "athletics")
		link(f, "contains", "sponsor")
		if i < 2 {
			link(f, "contains", "alumni")
		}
	}

	got := map[string]string{}
	siteLinkPivot(context.Background(), fg, []string{"example.com"}, []string{"example.com"},
		func(apex, signal, _ string, _ ...graph.WitnessEdge) { got[apex] = signal })
	if len(got) != 1 || got["exampleathletics.com"] != SigSiteLinkNamed {
		t.Errorf("candidates = %v, want exampleathletics.com alone", got)
	}
	if c, strong := HorizontalScore([]string{SigSiteLinkNamed, SigHomepageLinkNamed}, nil); strong || c > 60 {
		t.Errorf("homepage and site links = (%d, %v): one observation, not strong", c, strong)
	}
}

// A candidate whose own homepage links to the organization's site is
// corroborated; one whose homepage links elsewhere is not, and a domain is
// never made a candidate by linking to the organization.
func TestLinksBack(t *testing.T) {
	fg := graphtest.FakeGraph{Assets: map[string]graph.Asset{}}
	add := func(id, typ string, content map[string]any) {
		fg.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: content}
	}
	link := func(from, label, to string) {
		fg.Links = append(fg.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: "SimpleRelation"})
	}
	home := func(id, raw, host, linksTo, linkHost string) {
		add(id, "URL", map[string]any{"url": raw, "host": host})
		add(id+"-file", "File", map[string]any{"url": raw})
		link(id, "file", id+"-file")
		add(id+"-link", "URL", map[string]any{"url": linksTo, "host": linkHost})
		link(id+"-file", "contains", id+"-link")
	}
	home("athletics", "https://www.exampleathletics.com/", "www.exampleathletics.com", "https://www.example.com/",
		"www.example.com")
	home("store", "https://examplestore.com/", "examplestore.com", "https://acme.com/", "acme.com")
	home("news", "https://acmenews.com/", "acmenews.com", "https://example.com/", "example.com")

	got := map[string]string{}
	linksBack(context.Background(), namedGraph{fg}, []string{"exampleathletics.com", "examplestore.com"},
		[]string{"example.com"}, func(apex, signal, _ string, w ...graph.WitnessEdge) {
			if len(w) != 2 || w[0].Label != "file" || w[1].Label != "contains" {
				t.Errorf("%s witness %+v", apex, w)
			}
			got[apex] = signal
		})
	if len(got) != 1 || got["exampleathletics.com"] != SigLinksToOrganization {
		t.Errorf("corroborated = %v, want exampleathletics.com alone", got)
	}

	both := []string{SigHomepageLinkNamed, SigLinksToOrganization}
	c, strong := HorizontalScore(both, nil)
	one, _ := HorizontalScore(both[:1], nil)
	if strong || c <= one {
		t.Errorf("a homepage link both ways: confidence %d (strong %v), want above %d and not strong", c, strong, one)
	}
	if HorizontalAdmission(both, nil).Admits {
		t.Error("a homepage link both ways admitted a domain without review")
	}
}

// A candidate whose homepage notice names the organization, under any name
// it is known by, is corroborated; a vendor's notice, a mention outside a
// notice and a short name are not.
func TestHomepageNotices(t *testing.T) {
	fg := graphtest.FakeGraph{Assets: map[string]graph.Asset{}, EvidenceByID: map[string][]graph.Evidence{}}
	home := func(id, raw, host string, props ...graph.Evidence) {
		fg.Assets[id] = graph.Asset{ID: id, Type: "URL", Key: raw, Content: map[string]any{"url": raw, "host": host}}
		fg.Assets[id+"-file"] = graph.Asset{ID: id + "-file", Type: "File", Key: raw}
		fg.Links = append(fg.Links, graph.Relation{ID: id + "-file-edge", FromID: id, ToID: id + "-file",
			Label: "file", Type: "SimpleRelation"})
		fg.EvidenceByID[id+"-file"] = props
	}
	home("athletics", "https://acmeathletics.example/", "acmeathletics.example",
		graphtest.SimpleProp(fingerprint.PropCopyrightNotice, "© 2025 Acme College"))
	home("alumni", "https://www.acmealumni.example/", "www.acmealumni.example",
		graphtest.SimpleProp(fingerprint.PropSchemaOrgName, "Acme University"))
	home("store", "https://acmestore.example/", "acmestore.example",
		graphtest.SimpleProp(fingerprint.PropCopyrightNotice, "© 2025 Example Retail LLC"),
		graphtest.SimpleProp(fingerprint.PropSchemaOrgName, "Example Retail"))

	got := map[string]string{}
	names := []string{"Acme University", "Acme College", "Acme"}
	homepageNotices(context.Background(), namedGraph{fg},
		[]string{"acmeathletics.example", "acmealumni.example", "acmestore.example"}, names,
		[]string{"acme.example"}, func(apex, signal, _ string, w ...graph.WitnessEdge) {
			if len(w) != 1 || w[0].Label != "file" {
				t.Errorf("%s witness %+v", apex, w)
			}
			got[apex] = signal
		})
	if len(got) != 2 || got["acmeathletics.example"] != SigHomepageNamesOrg ||
		got["acmealumni.example"] != SigHomepageNamesOrg {
		t.Errorf("corroborated = %v, want the athletics and alumni sites", got)
	}

	home("short", "https://acmeshort.example/", "acmeshort.example",
		graphtest.SimpleProp(fingerprint.PropCopyrightNotice, "© 2025 Acme"))
	homepageNotices(context.Background(), namedGraph{fg}, []string{"acmeshort.example"}, []string{"Acme"},
		[]string{"acme.example"}, func(apex, _, _ string, _ ...graph.WitnessEdge) {
			t.Errorf("%s matched a name too short to count", apex)
		})
}

// A domain the organization's homepage links to without its name becomes a
// candidate only when its own homepage answers; one that does not is a lead
// to examine, and one another signal found gets the link as a signal.
func TestHomepageLeads(t *testing.T) {
	fg := graphtest.FakeGraph{Assets: map[string]graph.Asset{}, EvidenceByID: map[string][]graph.Evidence{}}
	asset := func(id, typ string, content map[string]any) {
		fg.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: content}
	}
	link := func(from, label, to string) {
		fg.Links = append(fg.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: "SimpleRelation"})
	}
	page := func(id, raw, host string) {
		asset(id, "URL", map[string]any{"url": raw, "host": host})
		asset(id+"-file", "File", map[string]any{"url": raw})
		link(id, "file", id+"-file")
	}

	asset("example.com", "FQDN", map[string]any{"name": "example.com"})
	page("home", "https://example.com/", "example.com")
	// the former athletics site's own archived homepage names the institution
	page("old", "https://acmepioneers.com/", "acmepioneers.com")
	fg.EvidenceByID["old-file"] = []graph.Evidence{
		graphtest.SimpleProp(fingerprint.PropCopyrightNotice, "© 2019 Example College")}
	link("home-file", "contains", "old")
	for _, l := range []struct{ id, raw, host string }{
		{"sponsor", "https://acmebank.com/", "acmebank.com"},
		{"redirect", "https://acmeevents.com/", "acmeevents.com"},
		{"named", "https://exampleathletics.com/", "exampleathletics.com"},
	} {
		asset(l.id+"-link", "URL", map[string]any{"url": l.raw, "host": l.host})
		link("home-file", "contains", l.id+"-link")
	}

	got := map[string][]string{}
	leads := homepageLeads(context.Background(), namedGraph{fg}, map[string]bool{"acmeevents.com": true},
		[]string{"example.com"}, []string{"example.com"}, []string{"Example University", "Example College"},
		func(apex, signal, _ string, _ ...graph.WitnessEdge) { got[apex] = append(got[apex], signal) })

	if s := got["acmepioneers.com"]; len(s) != 2 || s[0] != SigHomepageLink || s[1] != SigHomepageNamesOrg {
		t.Errorf("acmepioneers.com signals = %v, want the link and its footer", s)
	}
	if s := got["acmeevents.com"]; len(s) != 1 || s[0] != SigHomepageLink {
		t.Errorf("acmeevents.com signals = %v, want the link beside what found it", s)
	}
	if _, ok := got["acmebank.com"]; ok {
		t.Error("a linked sponsor whose homepage does not answer was made a candidate")
	}
	if _, ok := got["exampleathletics.com"]; ok {
		t.Error("a domain named after the organization was counted by the unnamed link signal")
	}
	if len(leads) != 1 || leads[0] != "acmebank.com" {
		t.Errorf("leads = %v, want acmebank.com to examine", leads)
	}
}
