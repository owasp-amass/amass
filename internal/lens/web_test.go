// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/graphtest"
)

func webEndpointByURL(eps []WebEndpoint, raw string) (WebEndpoint, bool) {
	for _, e := range eps {
		if e.URL == raw {
			return e, true
		}
	}
	return WebEndpoint{}, false
}

func TestFindWeb(t *testing.T) {
	g := graphtest.VendorFixture()
	add := func(id, raw string) {
		g.Assets[id] = graph.Asset{ID: id, Type: "URL", Key: raw, Content: map[string]any{"url": raw}}
	}
	link := func(from, label, to, rt string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: rt})
	}

	// The organization's website and an off-domain social profile.
	add("u-www", "https://www.owasp.org/")
	add("u-social", "https://twitter.com/owasp")
	link("owasp", "website", "u-www", "SimpleRelation")
	link("owasp", "social_media_profile", "u-social", "SimpleRelation")
	link("u-www", "domain", "www.owasp.org", "SimpleRelation")
	link("u-www", "ip_address", "ip-cdn", "SimpleRelation")

	// WordPress asset URLs on the site, reached because their domain is owned.
	for i, raw := range []string{
		"https://www.owasp.org/wp-includes/js/jquery/jquery.min.js?ver=3.4.1",
		"https://www.owasp.org/wp-includes/js/wp-embed.min.js?ver=6.5.2",
		"https://www.owasp.org/wp-content/themes/astra/style.css?ver=4.6.1",
	} {
		id := "u-wp" + string(rune('a'+i))
		add(id, raw)
		link(id, "domain", "www.owasp.org", "SimpleRelation")
	}

	r, err := FindWeb(context.Background(), g, graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}

	if r.Total < 5 {
		t.Fatalf("total URLs = %d (%+v)", r.Total, r)
	}
	// The website and WordPress URLs are on an owned domain.
	www, ok := webEndpointByURL(r.Endpoints, "https://www.owasp.org/")
	if !ok {
		t.Fatalf("the website is not an owned-domain endpoint: %+v", r.Endpoints)
	}
	if www.Host != "www.owasp.org" || www.Scheme != "https" {
		t.Errorf("website endpoint = %+v", www)
	}
	if len(www.Addresses) == 0 {
		t.Errorf("website endpoint has no stored address: %+v", www)
	}
	// a site is as large as its pages: neither its files nor one page's
	// other addresses count
	if len(r.Sites) != 1 || r.Sites[0].Host != "www.owasp.org" || r.Sites[0].Pages != 1 || r.Sites[0].ID != "www.owasp.org" {
		t.Errorf("sites = %+v", r.Sites)
	}
	// The social profile is off-domain.
	if _, ok := webEndpointByURL(r.External, "https://twitter.com/owasp"); !ok {
		t.Errorf("social profile not classified off-domain: %+v", r.External)
	}
	// WordPress is recognized on the site.
	var wp *WebApplication
	for i := range r.Applications {
		if r.Applications[i].Product == "WordPress" {
			wp = &r.Applications[i]
		}
	}
	if wp == nil || wp.Site != "https://www.owasp.org" {
		t.Fatalf("WordPress not recognized: %+v", r.Applications)
	}

	text := r.Text()
	for _, want := range []string{"Web presence of", "Endpoints on its domains", "WordPress"} {
		if !strings.Contains(text, want) {
			t.Errorf("report lacks %q:\n%s", want, text)
		}
	}
}

func TestWebSites(t *testing.T) {
	at := func(host, raw string) WebEndpoint { return WebEndpoint{Host: host, URL: raw} }
	got := webSites([]WebEndpoint{at("a.example", "https://a.example/"), at("a.example", "http://a.example"),
		at("a.example", "https://a.example/news?page=2"), at("a.example", "https://a.example/news/"),
		at("a.example", "https://a.example/logo.png"), at("b.example", "https://b.example/x"),
		at("B.example", "https://b.example/y"), at("b.example", "https://b.example/z"),
		{Host: "gone.example", URL: "https://gone.example/", Historical: true}})
	want := []WebSite{{Host: "b.example", Pages: 3}, {Host: "a.example", Pages: 2}}
	if !slices.Equal(got, want) {
		t.Errorf("sites = %+v", got)
	}
}

// A page shows every address, not the few a report in words lists.
func TestWebReportViewsEveryAddress(t *testing.T) {
	all := make([]WebEndpoint, 120)
	for i := range all {
		all[i] = WebEndpoint{Host: "a.example", URL: "https://a.example/" + strconv.Itoa(i)}
	}
	v, err := ViewReport(LensWeb, WebReport{Endpoints: all[:webExamples], Sites: webSites(all),
		all: map[string][]WebEndpoint{"endpoints": all}}, 1000)
	if err != nil || len(v.Tables) != 2 || len(v.Tables[1].Rows) != 120 || len(v.Charts) != 1 {
		t.Errorf("%d tables, %d charts, %v", len(v.Tables), len(v.Charts), err)
	}
}

// TestFindWebEmpty reports nothing when no URL is controlled.
func TestFindWebEmpty(t *testing.T) {
	g := graphtest.VendorFixture()
	r, err := FindWeb(context.Background(), g, graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Total != 0 || len(r.Endpoints) != 0 {
		t.Errorf("expected no web presence, got %+v", r)
	}
	if !strings.Contains(r.Text(), "No stored URL") {
		t.Errorf("unexpected text:\n%s", r.Text())
	}
}

// An archived URL is marked with its first capture; one on an owned name
// with no stored address is a historical endpoint, while one whose host
// still resolves is not.
func TestFindWebMarksArchivedAndHistoricalEndpoints(t *testing.T) {
	g := graphtest.VendorFixture()
	if g.EvidenceByID == nil {
		g.EvidenceByID = map[string][]graph.Evidence{}
	}
	url := func(id, raw, host, firstSeen string) {
		g.Assets[id] = graph.Asset{ID: id, Type: "URL", Key: raw, Content: map[string]any{"url": raw}}
		g.Links = append(g.Links, graph.Relation{ID: id + "-domain", FromID: id, ToID: host, Label: "domain",
			Type: "SimpleRelation"})
		if firstSeen != "" {
			g.EvidenceByID[id] = []graph.Evidence{graphtest.SimpleProp(propArchiveFirstSeen, firstSeen)}
		}
	}

	// old.owasp.org is an owned name with no stored address.
	g.Assets["old.owasp.org"] = graph.Asset{ID: "old.owasp.org", Type: "FQDN", Key: "old.owasp.org",
		Content: map[string]any{"name": "old.owasp.org"}}
	g.Links = append(g.Links, graph.Relation{ID: "owasp.org-node-old", FromID: "owasp.org",
		ToID: "old.owasp.org", Label: "node", Type: "SimpleRelation"})

	url("u-old", "https://old.owasp.org/login.php?next=/admin", "old.owasp.org", "2014-05-06T07:08:09Z")
	url("u-arch", "https://www.owasp.org/about", "www.owasp.org", "2019-03-04T05:06:07Z")
	url("u-live", "https://www.owasp.org/", "www.owasp.org", "")

	r, err := FindWeb(context.Background(), g, graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}

	if r.Archived != 2 {
		t.Errorf("archived = %d, want 2", r.Archived)
	}
	if len(r.Historical) != 1 || r.Historical[0].URL != "https://old.owasp.org/login.php?next=/admin" ||
		r.Historical[0].ArchivedSince != "2014-05-06T07:08:09Z" {
		t.Errorf("historical = %+v", r.Historical)
	}
	if e, ok := webEndpointByURL(r.Endpoints, "https://www.owasp.org/about"); !ok || e.ArchivedSince == "" ||
		e.Historical {
		t.Errorf("archived endpoint on a resolving host = %+v (found %v)", e, ok)
	}
	if e, ok := webEndpointByURL(r.Endpoints, "https://www.owasp.org/"); !ok || e.ArchivedSince != "" {
		t.Errorf("live endpoint = %+v (found %v)", e, ok)
	}

	text := r.Text()
	for _, want := range []string{"2 of them were captured by web archives",
		"Archived endpoints whose host has no stored address",
		"https://old.owasp.org/login.php?next=/admin (archived since 2014-05-06)"} {
		if !strings.Contains(text, want) {
			t.Errorf("report lacks %q:\n%s", want, text)
		}
	}
}

// The scripts the subject's crawled pages load from other organizations'
// domains are grouped by domain; its own scripts are not listed.
func TestFindWebThirdPartyScripts(t *testing.T) {
	g := graphtest.VendorFixture()
	add := func(id, typ string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: content}
	}
	link := func(from, label, to string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: "SimpleRelation"})
	}
	script := func(id, raw string) {
		add(id, "File", map[string]any{"url": raw, "type": "text/javascript"})
	}
	for _, p := range []string{"home", "about"} {
		raw := "https://owasp.org/" + p
		add("u-"+p, "URL", map[string]any{"url": raw, "host": "owasp.org", "scheme": "https"})
		add("f-"+p, "File", map[string]any{"url": raw, "type": "text/html"})
		link("u-"+p, "domain", "owasp.org")
		link("u-"+p, "file", "f-"+p)
	}
	script("s-cdn", "https://cdn.example.net/lib.js")
	script("s-tag", "http://tags.example.net/t.js")
	script("s-own", "https://owasp.org/app.js")
	link("f-home", "contains", "s-cdn")
	link("f-home", "contains", "s-own")
	link("f-about", "contains", "s-cdn")
	link("f-about", "contains", "s-tag")
	// www is an alias into a CDN's name; its pages are still read
	add("edge.cdn.example.org", "FQDN", map[string]any{"name": "edge.cdn.example.org"})
	g.Links = append(g.Links, graph.Relation{ID: "www-cname", FromID: "www.owasp.org", ToID: "edge.cdn.example.org",
		Label: "dns_record", Type: "BasicDNSRelation", Content: map[string]any{"header": map[string]any{"rr_type": 5}}})
	add("u-www-page", "URL", map[string]any{"url": "https://www.owasp.org/", "host": "www.owasp.org", "scheme": "https"})
	add("f-www-page", "File", map[string]any{"url": "https://www.owasp.org/", "type": "text/html"})
	link("u-www-page", "domain", "www.owasp.org")
	link("u-www-page", "file", "f-www-page")
	link("f-www-page", "contains", "s-cdn")

	r, err := FindWeb(context.Background(), g, graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Scripts) != 1 {
		t.Fatalf("scripts = %+v", r.Scripts)
	}
	s := r.Scripts[0]
	if s.Domain != "example.net" || s.Pages != 3 || !s.Plaintext ||
		!slices.Equal(s.Hosts, []string{"cdn.example.net", "tags.example.net"}) ||
		!slices.Equal(s.Sites, []string{"owasp.org", "www.owasp.org"}) {
		t.Errorf("source = %+v", s)
	}
	if text := r.Text(); !strings.Contains(text, "example.net: 3 page(s) on owasp.org, www.owasp.org") ||
		!strings.Contains(text, "loaded over plain HTTP") {
		t.Errorf("report:\n%s", text)
	}
}

// Names whose crawled home page repeats another host's site are grouped by
// that site.
func TestFindWebSameSites(t *testing.T) {
	g := graphtest.VendorFixture()
	if g.EvidenceByID == nil {
		g.EvidenceByID = map[string][]graph.Evidence{}
	}
	g.Assets["u-www-home"] = graph.Asset{ID: "u-www-home", Type: "URL", Key: "https://www.owasp.org/",
		Content: map[string]any{"url": "https://www.owasp.org/", "host": "www.owasp.org", "path": "/"}}
	g.Links = append(g.Links, graph.Relation{ID: "u-www-home-domain", FromID: "u-www-home", ToID: "www.owasp.org",
		Label: "domain", Type: "SimpleRelation"})
	g.EvidenceByID["u-www-home"] = []graph.Evidence{
		{Kind: httpResponseKind, Property: map[string]any{"status_code": 200}},
		graphtest.SimpleProp("same_site_as", "https://owasp.org/"),
	}

	r, err := FindWeb(context.Background(), g, graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.SameSites) != 1 || r.SameSites[0].Site != "https://owasp.org/" ||
		!slices.Equal(r.SameSites[0].Hosts, []string{"www.owasp.org"}) {
		t.Fatalf("same sites = %+v", r.SameSites)
	}
	if !strings.Contains(r.Text(), "1 name(s) serve the same site as https://owasp.org/") {
		t.Errorf("report:\n%s", r.Text())
	}
}
