// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package webfiles

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
	oamplat "github.com/owasp-amass/open-asset-model/platform"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// webEvent returns an active session scoped to example.com and the event for
// the web service on port 443 of host.
func webEvent(t *testing.T, host string) (*plugintest.Session, *plugintest.Dispatcher, *et.Event) {
	t.Helper()

	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Config().Active = true
	sess.Scope().AddDomain("example.com")
	d := &plugintest.Dispatcher{}
	serv := sess.Asset(t, webService(host, 443))
	return sess, d, &et.Event{Entity: serv, Session: sess, Dispatcher: d}
}

// webService returns the web service the HTTP probe stores for host:port.
func webService(host string, port int) *oamplat.Service {
	serv := support.ServiceWithIdentifier(host, "tcp", port)
	serv.Type = "web-service"
	return serv
}

// out returns the assets an entity links to by label.
func out(t *testing.T, sess *plugintest.Session, from *dbt.Entity, label string) []*dbt.Entity {
	t.Helper()

	ctx := context.Background()
	edges, err := sess.DB().OutgoingEdges(ctx, from, time.Time{}, label)
	if err != nil {
		return nil
	}
	var res []*dbt.Entity
	for _, edge := range edges {
		if a, err := sess.DB().FindEntityById(ctx, edge.ToEntity.ID); err == nil {
			res = append(res, a)
		}
	}
	return res
}

// urlsOf returns the raw URLs of entities, sorted.
func urlsOf(ents []*dbt.Entity) []string {
	var res []string
	for _, e := range ents {
		if u, ok := e.Asset.(*oamurl.URL); ok {
			res = append(res, u.Raw)
		}
	}
	sort.Strings(res)
	return res
}

// hostFile returns the stored URL entity of a file read from a host.
func hostFile(t *testing.T, sess *plugintest.Session, raw string) *dbt.Entity {
	t.Helper()

	ents, err := sess.DB().FindEntitiesByContent(context.Background(), oam.URL, time.Time{}, 0,
		dbt.ContentFilters{"url": raw})
	if err != nil || len(ents) != 1 {
		t.Fatalf("%s not stored: %v, %v; requests %v", raw, ents, err, sess.Web().Requests())
	}
	return ents[0]
}

func TestRobotsAndSitemaps(t *testing.T) {
	sess, d, e := webEvent(t, "www.example.com")
	web := sess.Web()
	web.Reply("GET www.example.com/robots.txt", http.StatusOK, "User-agent: *\nDisallow: /internal/\n"+
		"Sitemap: https://www.example.com/sitemap_index.xml\nSitemap: https://cdn.example.net/sitemap.xml\n")
	web.Reply("GET www.example.com/sitemap_index.xml", http.StatusOK,
		`<sitemapindex><sitemap><loc>https://www.example.com/pages.xml</loc></sitemap></sitemapindex>`)
	web.Reply("GET www.example.com/pages.xml", http.StatusOK, `<urlset>
	  <url><loc>https://www.example.com/about</loc></url>
	  <url><loc>https://www.example.com/images/thumb/Thumbs.db</loc></url>
	  <url><loc>https://www.example.com/images/logo.png</loc></url>
	  <url><loc>https://careers.example.com/jobs</loc></url>
	  <url><loc>https://partner.example.org/offer</loc></url></urlset>`)

	r := NewRobots().(*robots)
	r.log, r.catalog = quiet, semantics.WebFilesCatalog()
	if err := r.check(e); err != nil {
		t.Fatal(err)
	}

	robotsEnt := hostFile(t, sess, "https://www.example.com/robots.txt")
	if got := urlsOf(out(t, sess, robotsEnt, "disallowed")); !slices.Equal(got,
		[]string{"https://www.example.com/internal/"}) {
		t.Errorf("disallowed = %v", got)
	}
	if got := urlsOf(out(t, sess, robotsEnt, "sitemap")); !slices.Equal(got,
		[]string{"https://cdn.example.net/sitemap.xml", "https://www.example.com/sitemap_index.xml"}) {
		t.Errorf("sitemaps = %v", got)
	}
	index := hostFile(t, sess, "https://www.example.com/sitemap_index.xml")
	pages := hostFile(t, sess, "https://www.example.com/pages.xml")
	if got := out(t, sess, index, "sitemap"); len(got) != 1 {
		t.Errorf("the index's sitemaps = %v", got)
	}
	// the static files are not pages
	if got := urlsOf(out(t, sess, pages, "page")); len(got) != 3 {
		t.Errorf("pages = %v", got)
	}
	// the out-of-scope sitemap is stored, never read, and only the
	// in-scope page host is dispatched
	for _, req := range web.Requests() {
		if req == "GET cdn.example.net/sitemap.xml" {
			t.Error("the out-of-scope sitemap was read")
		}
	}
	if got := d.Names(); !slices.Equal(got, []string{"careers.example.com"}) {
		t.Errorf("dispatched = %v", got)
	}
	// the robots.txt disallowed path is never fetched
	for _, req := range web.Requests() {
		if req == "GET www.example.com/internal/" {
			t.Error("a disallowed path was fetched")
		}
	}

	// Within the TTL the host is not read again.
	sent := len(web.Requests())
	if err := r.check(e); err != nil {
		t.Fatal(err)
	}
	if len(web.Requests()) != sent {
		t.Error("the host was read again within the TTL")
	}
}

func TestRobotsFallsBackToTheDefaultSitemap(t *testing.T) {
	sess, _, e := webEvent(t, "example.com")
	sess.Web().Reply("GET example.com/sitemap.xml", http.StatusOK,
		`<urlset><url><loc>https://example.com/a</loc></url></urlset>`)

	r := NewRobots().(*robots)
	r.log, r.catalog = quiet, semantics.WebFilesCatalog()
	if err := r.check(e); err != nil {
		t.Fatal(err)
	}
	if got := out(t, sess, hostFile(t, sess, "https://example.com/sitemap.xml"), "page"); len(got) != 1 {
		t.Errorf("pages = %v", got)
	}
}

func TestWebFilesNeedActiveModeAndAnInScopeHost(t *testing.T) {
	for name, setup := range map[string]func(*plugintest.Session) *et.Event{
		"passive": func(s *plugintest.Session) *et.Event {
			s.Config().Active = false
			return nil
		},
		"out of scope": func(s *plugintest.Session) *et.Event {
			serv := s.Asset(t, webService("www.example.org", 443))
			return &et.Event{Entity: serv, Session: s, Dispatcher: &plugintest.Dispatcher{}}
		},
		"another port": func(s *plugintest.Session) *et.Event {
			serv := s.Asset(t, webService("www.example.com", 8443))
			return &et.Event{Entity: serv, Session: s, Dispatcher: &plugintest.Dispatcher{}}
		},
		"an address": func(s *plugintest.Session) *et.Event {
			serv := s.Asset(t, webService("192.0.2.1", 443))
			return &et.Event{Entity: serv, Session: s, Dispatcher: &plugintest.Dispatcher{}}
		},
	} {
		sess, _, e := webEvent(t, "www.example.com")
		web := sess.Web()
		if alt := setup(sess); alt != nil {
			e = alt
		}
		c := NewCrossDomain().(*crossDomain)
		c.log, c.catalog = quiet, semantics.WebFilesCatalog().CrossDomain
		if err := c.check(e); err != nil {
			t.Fatal(err)
		}
		if got := web.Requests(); len(got) != 0 {
			t.Errorf("%s: requests %v", name, got)
		}
	}
}

func TestAppAssociation(t *testing.T) {
	sess, d, e := webEvent(t, "www.example.com")
	web := sess.Web()
	web.Reply("GET www.example.com/.well-known/assetlinks.json", http.StatusOK,
		`[{"target":{"namespace":"android_app","package_name":"com.example.app"}},
		  {"relation":["delegate_permission/common.get_login_creds"],
		   "target":{"namespace":"web","site":"https://login.example.com"}},
		  {"relation":["delegate_permission/common.get_login_creds"],
		   "target":{"namespace":"web","site":"https://www.example.net"}},
		  {"relation":["delegate_permission/common.get_login_creds"],
		   "target":{"namespace":"web","site":"https://www.example.com"}}]`)
	web.Reply("GET www.example.com/apple-app-site-association", http.StatusOK,
		`{"webcredentials":{"apps":["ABCDE12345.com.example.app"]}}`)

	a := NewAppAssociation().(*appAssociation)
	a.log, a.catalog = quiet, semantics.WebFilesCatalog().AppAssociation
	if err := a.check(e); err != nil {
		t.Fatal(err)
	}

	got := map[string]string{}
	for _, raw := range []string{"https://www.example.com/.well-known/assetlinks.json",
		"https://www.example.com/apple-app-site-association"} {
		f := hostFile(t, sess, raw)
		if len(out(t, sess, f, "domain")) != 1 {
			t.Errorf("%s is not joined to its host", raw)
		}
		for _, id := range out(t, sess, f, "fingerprint") {
			if ident, ok := id.Asset.(*general.Identifier); ok {
				got[ident.Type] = ident.ID
			}
		}
	}
	want := map[string]string{fingerprint.AndroidApp: "com.example.app",
		fingerprint.AppleApp: "ABCDE12345.com.example.app", fingerprint.AppleTeam: "ABCDE12345"}
	if len(got) != len(want) {
		t.Fatalf("fingerprints = %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}

	// the sites that share the host's sign-ins, but not the host itself;
	// those in scope are dispatched
	f := hostFile(t, sess, "https://www.example.com/.well-known/assetlinks.json")
	var sites []string
	for _, ent := range out(t, sess, f, "shares_credentials") {
		if fq, ok := ent.Asset.(*oamdns.FQDN); ok {
			sites = append(sites, fq.Name)
		}
	}
	sort.Strings(sites)
	if !slices.Equal(sites, []string{"login.example.com", "www.example.net"}) {
		t.Errorf("sign-in sites = %v", sites)
	}
	// the sign-in site in scope, and the Apple app, for the App Store to be
	// asked about it; the Android app and the team are not sent on
	if got := d.Names(); !slices.Equal(got, []string{"login.example.com", "apple_app:ABCDE12345.com.example.app"}) {
		t.Errorf("dispatched = %v", got)
	}
}

func TestCrossDomain(t *testing.T) {
	sess, d, e := webEvent(t, "www.example.com")
	sess.Web().Reply("GET www.example.com/crossdomain.xml", http.StatusOK, `<cross-domain-policy>
	  <allow-access-from domain="*.example.com"/><allow-access-from domain="media.example.net"/>
	</cross-domain-policy>`)

	c := NewCrossDomain().(*crossDomain)
	c.log, c.catalog = quiet, semantics.WebFilesCatalog().CrossDomain
	if err := c.check(e); err != nil {
		t.Fatal(err)
	}

	f := hostFile(t, sess, "https://www.example.com/crossdomain.xml")
	var names []string
	for _, ent := range out(t, sess, f, "allowed_origin") {
		if fq, ok := ent.Asset.(*oamdns.FQDN); ok {
			names = append(names, fq.Name)
		}
	}
	sort.Strings(names)
	if !slices.Equal(names, []string{"example.com", "media.example.net"}) {
		t.Errorf("allowed origins = %v", names)
	}
	if got := d.Names(); !slices.Equal(got, []string{"example.com"}) {
		t.Errorf("dispatched = %v", got)
	}
}

// A host that does not answer is not marked checked, so the next event reads
// its files; one that answered is not read again within the TTL.
func TestWebFilesRetryAHostThatDidNotAnswer(t *testing.T) {
	sess, _, e := webEvent(t, "www.example.com")
	r := NewRobots().(*robots)
	r.log, r.catalog = quiet, semantics.WebFilesCatalog()

	sess.Web().Down("www.example.com")
	if err := r.check(e); err != nil {
		t.Fatal(err)
	}
	sent := len(sess.Web().Requests())

	sess.Web().Up("www.example.com")
	if err := r.check(e); err != nil {
		t.Fatal(err)
	}
	if len(sess.Web().Requests()) == sent {
		t.Fatal("the host was not read again after it did not answer")
	}

	sent = len(sess.Web().Requests())
	if err := r.check(e); err != nil || len(sess.Web().Requests()) != sent {
		t.Errorf("read again within the TTL: %v", err)
	}
}
