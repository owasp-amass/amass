// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/amass/v6/internal/fingerprint"
	"github.com/owasp-amass/amass/v6/internal/semantics"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamfile "github.com/owasp-amass/open-asset-model/file"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamplat "github.com/owasp-amass/open-asset-model/platform"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

func TestCrawlerStoresPagesAndLinks(t *testing.T) {
	c := newTestCrawler(t)
	sess, d, e := webEvent(t)
	site(sess, http.StatusOK)
	// an earlier session read shop's web files
	webFilesDone(t, sess, "shop.example.com")
	time.Sleep(2 * time.Millisecond)
	sess.SetStartTime(time.Now())

	if err := c.check(e); err != nil {
		t.Fatal(err)
	}

	reqs := sess.Web().Requests()
	sort.Strings(reqs)
	want := []string{"GET www.example.com/", "GET www.example.com/about", "GET www.example.com/about/",
		"GET www.example.com/robots.txt"}
	if !slices.Equal(reqs, want) {
		t.Fatalf("requests = %v, want %v (nothing disallowed, no stylesheet, the other host in scope "+
			"followed, not the partner)", reqs, want)
	}

	// the home page is a File holding its links and its title
	home := urlEntity(t, sess, "https://www.example.com/")
	files := related(t, sess, home, "file")
	if len(files) != 1 {
		t.Fatalf("files of the home page = %v", files)
	}
	if f := files[0].Asset.(*oamfile.File); f.Type != "text/html" {
		t.Errorf("file = %+v", f)
	}
	var linked, scripts []string
	for _, ent := range related(t, sess, files[0], "contains") {
		switch a := ent.Asset.(type) {
		case *oamurl.URL:
			linked = append(linked, a.Raw)
		case *oamfile.File:
			scripts = append(scripts, a.Type+" "+a.URL)
		}
	}
	// the script the page loads is a File of the script type, not a link
	if !slices.Equal(scripts, []string{"text/javascript https://cdn.example.net/lib.js"}) ||
		slices.Contains(linked, "https://cdn.example.net/lib.js") {
		t.Errorf("scripts %v, links %v", scripts, linked)
	}
	for _, l := range []string{"https://www.example.com/about", "https://www.example.com/private/notes",
		"https://www.example.com/files/plan.pdf", "https://partner.example.org/"} {
		if !slices.Contains(linked, l) {
			t.Errorf("the home page's links %v lack %s", linked, l)
		}
	}

	// the login form is a property of the page's URL
	tags, _ := sess.DB().FindEntityTags(context.Background(), home, time.Time{}, semantics.LoginFormProperty)
	if len(tags) != 1 || tags[0].Property.(*oamgen.SimpleProperty).PropertyValue != "https://www.example.com/login" {
		t.Errorf("login form tags = %v", tags)
	}
	// every form is kept as its method and action, and the outside script
	// the page loads without an integrity hash is named on its URL
	for name, want := range map[string]string{semantics.FormProperty: "POST https://www.example.com/login",
		semantics.UnpinnedScriptProperty: "https://cdn.example.net/lib.js"} {
		tags, _ := sess.DB().FindEntityTags(context.Background(), home, time.Time{}, name)
		if len(tags) != 1 || tags[0].Property.(*oamgen.SimpleProperty).PropertyValue != want {
			t.Errorf("%s tags = %v", name, tags)
		}
	}

	// every answer's status and headers are on its URL, kept without what
	// changes with every answer
	homeResp := responses(t, sess, home)
	if len(homeResp) != 1 || homeResp[0].StatusCode != 200 || homeResp[0].Headers["Date"] != nil ||
		!slices.Equal(homeResp[0].Headers["Set-Cookie"], []string{"sid; Path=/; Secure; HttpOnly"}) {
		t.Errorf("the home page's responses = %+v", homeResp)
	}
	moved := responses(t, sess, urlEntity(t, sess, "https://www.example.com/about"))
	if len(moved) != 1 || moved[0].StatusCode != http.StatusMovedPermanently ||
		!slices.Equal(moved[0].Headers["Location"], []string{"/about/"}) {
		t.Errorf("the redirect's responses = %+v", moved)
	}

	// the redirect is an edge to its target, joined to the target's host
	targets := related(t, sess, urlEntity(t, sess, "https://www.example.com/about"), "redirects_to")
	if len(targets) != 1 || targets[0].Asset.(*oamurl.URL).Raw != "https://www.example.com/about/" ||
		len(related(t, sess, targets[0], "domain")) != 1 {
		t.Errorf("redirect targets = %v", targets)
	}

	// the page's title is a fingerprint on its URL
	var titles []string
	for _, ent := range related(t, sess, home, "fingerprint") {
		if id, ok := ent.Asset.(*oamgen.Identifier); ok && id.Type == fingerprint.Title {
			titles = append(titles, id.ID)
		}
	}
	if !slices.Equal(titles, []string{"Home"}) {
		t.Errorf("title fingerprints = %v", titles)
	}

	// the redirect target was read too; the redirect itself is no File
	if len(related(t, sess, urlEntity(t, sess, "https://www.example.com/about/"), "file")) != 1 ||
		len(related(t, sess, urlEntity(t, sess, "https://www.example.com/about"), "file")) != 0 {
		t.Error("the redirect was stored as a page, or its target was not")
	}

	// the other host in scope and the document are dispatched; the partner is not
	// the linked host the web files read before the session is handed off
	// as its own Service event, not crawled inside this one
	var names []string
	var handed []*et.Event
	for _, ev := range d.Events() {
		switch a := ev.Entity.Asset.(type) {
		case *oamdns.FQDN:
			names = append(names, a.Name)
		case *oamurl.URL:
			names = append(names, a.Raw)
		case *oamplat.Service:
			handed = append(handed, ev)
		}
	}
	sort.Strings(names)
	if !slices.Equal(names, []string{"https://www.example.com/files/plan.pdf", "shop.example.com"}) {
		t.Errorf("dispatched %v", names)
	}
	if len(handed) != 1 || handed[0].Name != "shop.example.com" {
		t.Fatalf("handed off %v, want shop.example.com's web service", handed)
	}

	// the service is monitored: no second crawl within the TTL
	sent := len(sess.Web().Requests())
	if err := c.check(e); err != nil || len(sess.Web().Requests()) != sent {
		t.Errorf("crawled again within the TTL: %v", err)
	}
	// the handed-off event crawls the linked host, one hop: nothing it
	// links to is handed off in turn
	se := &et.Event{Name: handed[0].Name, Entity: handed[0].Entity, Session: sess, Dispatcher: d}
	if err := c.check(se); err != nil || !slices.Contains(sess.Web().Requests(), "GET shop.example.com/") {
		t.Errorf("the handed-off host was not crawled: %v, %v", err, sess.Web().Requests())
	}
	services := 0
	for _, ev := range d.Events() {
		if _, ok := ev.Entity.Asset.(*oamplat.Service); ok {
			services++
		}
	}
	if services != 1 {
		t.Errorf("%d web services handed off, want only the first", services)
	}

	// the robots.txt answer is stored like a page's
	if r := responses(t, sess, urlEntity(t, sess, "https://www.example.com/robots.txt")); len(r) != 1 || r[0].StatusCode != 200 {
		t.Errorf("robots.txt responses = %+v", r)
	}
}

// A robots.txt redirect is followed to a host in scope; one out of scope sets
// no rules.
func TestCrawlerFollowsRobotsRedirects(t *testing.T) {
	for _, tc := range []struct {
		name, to string
		private  bool // whether /private is fetched
		reqs     []string
	}{
		{"in scope", "https://static.example.com/robots.txt", false,
			[]string{"GET static.example.com/robots.txt", "GET www.example.com/robots.txt"}},
		{"out of scope", "https://sso.example.org/login", true,
			[]string{"GET www.example.com/robots.txt"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestCrawler(t)
			c.rules.MaxFollowedHosts = 0
			sess, _, e := webEvent(t)
			w := sess.Web()
			w.Handle("GET www.example.com/robots.txt", func(rw http.ResponseWriter, r *http.Request) {
				http.Redirect(rw, r, tc.to, http.StatusFound)
			})
			w.Reply("GET static.example.com/robots.txt", http.StatusOK, "User-agent: *\nDisallow: /private\n")
			w.Handle("GET www.example.com/{$}", func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Content-Type", "text/html")
				_, _ = io.WriteString(rw, `<a href="/private/x">x</a>`)
			})

			if err := c.check(e); err != nil {
				t.Fatal(err)
			}
			var robots []string
			fetched := false
			for _, r := range w.Requests() {
				if strings.HasSuffix(r, "/robots.txt") {
					robots = append(robots, r)
				}
				fetched = fetched || r == "GET www.example.com/private/x"
			}
			sort.Strings(robots)
			if !slices.Equal(robots, tc.reqs) || fetched != tc.private {
				t.Errorf("requests = %v", w.Requests())
			}
			if r := responses(t, sess, urlEntity(t, sess, "https://www.example.com/robots.txt")); len(r) != 1 ||
				r[0].StatusCode != http.StatusFound {
				t.Errorf("the redirect's responses = %+v", r)
			}
		})
	}
}

// A page's links are stored one per other host first, then its own.
func TestPickLinks(t *testing.T) {
	links := []string{"https://www.example.com/a", "https://www.example.com/b", "https://cdn.example.net/x.js",
		"https://cdn.example.net/y.js", "https://www.example.com/c", "http://example.com/"}
	got := pickLinks("www.example.com", links, 4)
	want := []string{"https://cdn.example.net/x.js", "http://example.com/", "https://www.example.com/a",
		"https://www.example.com/b"}
	if !slices.Equal(got, want) {
		t.Errorf("pickLinks = %v, want %v", got, want)
	}
}

// A robots.txt that cannot be read keeps the crawler out.
func TestCrawlerStopsWhenRobotsCannotBeRead(t *testing.T) {
	c := newTestCrawler(t)
	sess, _, e := webEvent(t)
	site(sess, http.StatusServiceUnavailable)

	if err := c.check(e); err != nil {
		t.Fatal(err)
	}
	if reqs := sess.Web().Requests(); !slices.Equal(reqs, []string{"GET www.example.com/robots.txt"}) {
		t.Errorf("requests = %v", reqs)
	}
}

// Passive mode crawls nothing.
func TestCrawlerPassive(t *testing.T) {
	c := newTestCrawler(t)
	sess, _, e := webEvent(t)
	site(sess, http.StatusOK)
	sess.Config().Active = false
	if err := c.check(e); err != nil || len(sess.Web().Requests()) != 0 {
		t.Errorf("crawled in passive mode: %v %v", err, sess.Web().Requests())
	}
}

// A page larger than max_bytes is stored without its links.
func TestCrawlerSkipsTheLinksOfTruncatedPages(t *testing.T) {
	b := &builtin{
		fetch: func(_ context.Context, u string, _ int64) (*Response, error) {
			return &Response{Status: 200, ContentType: "text/html", Body: []byte(`<a href="/next">n</a>`),
				Truncated: strings.HasSuffix(u, "/")}, nil
		},
		reads: semantics.Crawler().ReadsPage, skips: func(string) bool { return false }, maxLinks: 10,
	}
	var got []Page
	err := b.Crawl(context.Background(), Request{Seeds: []string{"https://www.example.com/"},
		Follow: func(_ *url.URL) bool { return true }, MaxPages: 5, MaxDepth: 2, MaxBytes: 10},
		func(p Page) error { got = append(got, p); return nil })
	if err != nil || len(got) != 1 || len(got[0].Links) != 0 {
		t.Errorf("pages = %+v, %v", got, err)
	}
}

// The pages the origin's stored sitemaps list are crawled though no page
// links them; a page on another host is not.
func TestCrawlerSeedsFromSitemaps(t *testing.T) {
	c := newTestCrawler(t)
	c.rules.MaxFollowedHosts = 0
	sess, _, e := webEvent(t)
	site(sess, http.StatusOK)
	sess.Web().Handle("GET www.example.com/hidden", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(rw, `<title>Hidden</title>`)
	})

	// as the Robots-Sitemaps plugin stores them
	ctx := context.Background()
	src := &et.Source{Name: "Robots-Sitemaps", Confidence: 90}
	robots := urlEntity(t, sess, "https://www.example.com/robots.txt")
	sm := support.LinkAsset(ctx, sess, robots, "sitemap", support.RawURLToOAM("https://www.example.com/sitemap.xml"), src)
	for _, p := range []string{"https://www.example.com/hidden", "https://shop.example.com/sale"} {
		support.LinkAsset(ctx, sess, sm, "page", support.RawURLToOAM(p), src)
	}

	if err := c.check(e); err != nil {
		t.Fatal(err)
	}
	reqs := sess.Web().Requests()
	if !slices.Contains(reqs, "GET www.example.com/hidden") || slices.Contains(reqs, "GET shop.example.com/sale") {
		t.Errorf("requests = %v", reqs)
	}
	if len(related(t, sess, urlEntity(t, sess, "https://www.example.com/hidden"), "file")) != 1 {
		t.Error("the sitemap's page was not stored as a page")
	}
}

// A plain-HTTP link to the crawled host is read over HTTPS; one to another
// host is not followed.
func TestCrawlerUpgradesSameHostHTTPLinks(t *testing.T) {
	b := &builtin{
		fetch: func(_ context.Context, _ string, _ int64) (*Response, error) {
			body := `<a href="http://www.example.com/news">n</a> <a href="http://other.example.com/x">o</a>`
			return &Response{Status: 200, ContentType: "text/html", Body: []byte(body)}, nil
		},
		reads: semantics.Crawler().ReadsPage, skips: func(string) bool { return false }, maxLinks: 10,
	}
	var got []string
	err := b.Crawl(context.Background(), Request{Seeds: []string{"https://www.example.com/"},
		Follow:   func(u *url.URL) bool { return u.Scheme == "https" && u.Host == "www.example.com" },
		MaxPages: 5, MaxDepth: 2, MaxBytes: 1 << 20},
		func(p Page) error { got = append(got, p.URL); return nil })
	if err != nil || !slices.Equal(got, []string{"https://www.example.com/", "https://www.example.com/news"}) {
		t.Errorf("pages = %v, %v", got, err)
	}
}

// A linked host whose web service the Robots-Sitemaps plugin has not read,
// or is reading in this session (its sitemaps may not be stored yet), is
// left to its own Service event.
func TestCrawlerWaitsForTheWebFiles(t *testing.T) {
	for _, read := range []bool{false, true} {
		c := newTestCrawler(t)
		sess, d, e := webEvent(t)
		site(sess, http.StatusOK)
		if read {
			webFilesDone(t, sess, "shop.example.com")
		}
		if err := c.check(e); err != nil {
			t.Fatal(err)
		}
		for _, r := range sess.Web().Requests() {
			if strings.HasPrefix(r, "GET shop.example.com/") {
				t.Errorf("read in this session %v: crawled the host: %v", read, sess.Web().Requests())
				break
			}
		}
		for _, ev := range d.Events() {
			if _, ok := ev.Entity.Asset.(*oamplat.Service); ok {
				t.Errorf("read in this session %v: handed off %s", read, ev.Name)
			}
		}
	}
}

// A host that does not answer is not marked crawled, so the next event tries
// it again; one that answered is not crawled again within the TTL.
func TestCrawlerRetriesAHostThatDidNotAnswer(t *testing.T) {
	c := newTestCrawler(t)
	c.rules.MaxFollowedHosts = 0
	sess, _, e := webEvent(t)
	site(sess, http.StatusOK)

	sess.Web().Down("www.example.com")
	if err := c.check(e); err != nil {
		t.Fatal(err)
	}
	if reqs := sess.Web().Requests(); !slices.Equal(reqs, []string{"GET www.example.com/robots.txt"}) {
		t.Fatalf("requests = %v", reqs)
	}

	sess.Web().Up("www.example.com")
	if err := c.check(e); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(sess.Web().Requests(), "GET www.example.com/") {
		t.Fatalf("the host was not tried again: %v", sess.Web().Requests())
	}

	sent := len(sess.Web().Requests())
	if err := c.check(e); err != nil || len(sess.Web().Requests()) != sent {
		t.Errorf("crawled again within the TTL: %v", err)
	}
}

// A page read within its TTL is not fetched again: the crawl walks it through
// its stored links, and a redirect through its stored Location; robots.txt
// is read once a session.
func TestCrawlerWalksPagesReadWithinTheTTL(t *testing.T) {
	c := newTestCrawler(t)
	c.rules.MaxFollowedHosts = 0
	sess, _, e := webEvent(t)
	site(sess, http.StatusOK)
	since := time.Now().Add(-time.Hour)

	if !c.crawl(e, "www.example.com", since, false).answered {
		t.Fatal("the site did not answer")
	}
	sent := len(sess.Web().Requests())
	if !c.crawl(e, "www.example.com", since, false).answered {
		t.Fatal("the site did not answer")
	}
	// robots.txt is read once a session (support.FetchRobots)
	if again := sess.Web().Requests()[sent:]; len(again) != 0 {
		t.Errorf("fetched again within the TTL: %v", again)
	}
}

// A host whose first page names another host in scope as its canonical site
// is read no further, and the canonical site is walked instead.
func TestCrawlerFollowsTheCanonicalSite(t *testing.T) {
	c := newTestCrawler(t)
	c.rules.MaxFollowedHosts = 0
	sess, _, e := webEvent(t)
	html := func(body string) http.HandlerFunc {
		return func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(rw, body)
		}
	}
	sess.Web().Handle("GET www.example.com/{$}", html(`<title>Home</title>
<link rel="canonical" href="https://apply.example.com/"><a href="/next">Next</a>`))
	sess.Web().Handle("GET www.example.com/next", html(`<title>Next</title>`))
	sess.Web().Handle("GET apply.example.com/{$}", html(`<title>Apply</title><a href="/form">Form</a>`))
	sess.Web().Handle("GET apply.example.com/form", html(`<title>Form</title>`))

	if err := c.check(e); err != nil {
		t.Fatal(err)
	}
	reqs := sess.Web().Requests()
	if slices.Contains(reqs, "GET www.example.com/next") || !slices.Contains(reqs, "GET apply.example.com/form") {
		t.Errorf("requests = %v", reqs)
	}
	ctx := context.Background()
	www := urlEntity(t, sess, "https://www.example.com/")
	same, _ := sess.DB().FindEntityTags(ctx, www, time.Time{}, semantics.SameSiteProperty)
	canon, _ := sess.DB().FindEntityTags(ctx, www, time.Time{}, semantics.CanonicalProperty)
	if len(same) != 1 || same[0].Property.Value() != "https://apply.example.com/" ||
		len(canon) != 1 || canon[0].Property.Value() != "https://apply.example.com/" {
		t.Errorf("same_site_as %v, canonical_url %v", same, canon)
	}
}
