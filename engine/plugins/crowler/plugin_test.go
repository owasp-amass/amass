// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crowler

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamfile "github.com/owasp-amass/open-asset-model/file"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

const (
	apiURL = "https://crowler.example.com"
	site   = "https://www.example.com/"
)

// crowlerEvent returns an active session scoped to example.com whose
// configuration names a CROWler and its account, the fake CROWler answering
// at that address, the plugin, and the event of the web service on port 443
// of www.example.com.
func crowlerEvent(t *testing.T) (*plugin, *fakeCROWler, *plugintest.Session, *plugintest.Dispatcher, *et.Event) {
	t.Helper()
	old := pollEvery
	pollEvery = 2 * time.Millisecond
	t.Cleanup(func() { pollEvery = old })

	sess := plugintest.NewSession(t)
	sess.TTL(60)
	cfg := sess.Config()
	cfg.Active = true
	cfg.CROWler = &config.CROWlerSettings{URL: apiURL}
	cfg.DataSrcConfigs = &config.DataSourceConfig{Datasources: []*config.DataSource{{Name: pluginName,
		Creds: map[string]*config.Credentials{"account": {Name: "account", Username: "amass", Password: "pw"}}}}}
	sess.Scope().AddDomain("example.com")

	f := newFakeCROWler()
	sess.Web().Handle("crowler.example.com/", f.ServeHTTP)

	p := NewCROWler().(*plugin)
	// the plugin's own client dials; the test's fake web answers in process
	p.http = sess.Clients().General
	p.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	d := &plugintest.Dispatcher{}
	serv := support.ServiceWithIdentifier("www.example.com", "tcp", 443)
	serv.Type = "web-service"
	return p, f, sess, d, &et.Event{Entity: sess.Asset(t, serv), Session: sess, Dispatcher: d}
}

// newJob is the job Take would queue for www.example.com, with what it was
// given back for.
func newJob(p *plugin, e *et.Event, wait time.Duration) (*job, *[]string) {
	var mu sync.Mutex
	var why []string
	client, _ := p.ready(e)
	return &job{p: p, e: e, client: client, host: "www.example.com", wait: wait, own: true,
		back: func(w string) {
			mu.Lock()
			defer mu.Unlock()
			why = append(why, w)
		}}, &why
}

func related(t *testing.T, sess *plugintest.Session, from *dbt.Entity, label string) []*dbt.Entity {
	t.Helper()
	ctx := context.Background()
	edges, _ := sess.DB().OutgoingEdges(ctx, from, time.Time{}, label)
	var out []*dbt.Entity
	for _, e := range edges {
		if a, err := sess.DB().FindEntityById(ctx, e.ToEntity.ID); err == nil {
			out = append(out, a)
		}
	}
	return out
}

func urlEntity(t *testing.T, sess *plugintest.Session, raw string) *dbt.Entity {
	t.Helper()
	ent, err := sess.DB().CreateAsset(context.Background(), support.RawURLToOAM(raw))
	if err != nil {
		t.Fatal(err)
	}
	return ent
}

// The pages of a CROWler that keeps nothing of a page but its title and
// links are stored with those; the Source is removed, and the web service
// remembers the crawl.
func TestJobStoresThePagesAndRemovesTheSource(t *testing.T) {
	p, f, sess, d, e := crowlerEvent(t)
	f.site[site] = []map[string]any{
		fakePage(site, "Home", site+"app/orders", "https://shop.example.com/", "https://partner.example.org/"),
		fakePage(site+"app/orders", "Orders", site),
		// a page of another host is not this site's
		fakePage("https://other.example.com/", "Other"),
	}
	j, why := newJob(p, e, time.Minute)
	j.run(context.Background())

	if len(*why) != 0 {
		t.Fatalf("the site was given back: %v", *why)
	}
	home := urlEntity(t, sess, site)
	files := related(t, sess, home, "file")
	if len(files) != 1 {
		t.Fatalf("files of the home page = %v", files)
	}
	if fl := files[0].Asset.(*oamfile.File); fl.Type != "text/html" || fl.Size != 0 {
		t.Errorf("file = %+v", fl)
	}
	tags, _ := sess.DB().FindEntityTags(context.Background(), files[0], time.Time{}, "title")
	if len(tags) != 1 || tags[0].Property.(*oamgen.SimpleProperty).PropertyValue != "Home" {
		t.Errorf("title tags = %v", tags)
	}
	var linked []string
	for _, ent := range related(t, sess, files[0], "contains") {
		if u, ok := ent.Asset.(*oamurl.URL); ok {
			linked = append(linked, u.Raw)
		}
	}
	slices.Sort(linked)
	if !slices.Equal(linked, []string{"https://partner.example.org/", "https://shop.example.com/", site + "app/orders"}) {
		t.Errorf("links = %v", linked)
	}
	// no answer was seen, so none is stored
	if tags, _ := sess.DB().FindEntityTags(context.Background(), home, time.Time{}, "http_response"); len(tags) != 0 {
		t.Errorf("a response was stored for a page the CROWler read: %v", tags)
	}
	if len(related(t, sess, urlEntity(t, sess, "https://other.example.com/"), "file")) != 0 {
		t.Error("a page of another host was stored as the site's")
	}
	// the other host in scope the pages name is handed on
	var hosts []string
	for _, ev := range d.Events() {
		if fq, ok := ev.Entity.Asset.(*oamdns.FQDN); ok {
			hosts = append(hosts, fq.Name)
		}
	}
	if !slices.Contains(hosts, "shop.example.com") || slices.Contains(hosts, "partner.example.org") {
		t.Errorf("hosts handed on = %v", hosts)
	}

	if !slices.Equal(f.removed, []string{site}) || len(f.sources) != 0 {
		t.Errorf("removed %v, left %v", f.removed, f.sources)
	}
	if !support.AssetMonitoredWithinTTL(sess, e.Entity, p.source, time.Now().Add(-time.Minute)) {
		t.Error("the web service does not remember the crawl")
	}
	// within the TTL the site is taken and left as it is
	if !p.Take(e, "www.example.com", func(string) {}) || len(f.added) != 1 {
		t.Errorf("a site crawled within its TTL was handed over again: %d sources added", len(f.added))
	}
}

// signIn is a page with what the built-in crawler reads of one: a form
// that asks for a password and a script from elsewhere without an
// integrity hash.
const signIn = `<html><head><title>Sign in</title><script src="https://cdn.example.net/lib.js"></script></head>
<body><form action="/session" method="post"><input type="password" name="p"></form>
<a href="/app/orders">Orders</a></body></html>`

// propertyValues returns the values of an entity's properties of a name.
func propertyValues(t *testing.T, sess *plugintest.Session, ent *dbt.Entity, name string) []string {
	t.Helper()
	tags, _ := sess.DB().FindEntityTags(context.Background(), ent, time.Time{}, name)
	var out []string
	for _, tag := range tags {
		if p, ok := tag.Property.(*oamgen.SimpleProperty); ok {
			out = append(out, p.PropertyValue)
		}
	}
	return out
}

// With the folder the CROWler writes its screenshots to named, a site's
// start page is marked with the image taken of it, by the name the CROWler
// gives it; when the folder holds none, the page is not marked.
func TestJobMarksTheStartPageWithItsScreenshot(t *testing.T) {
	for _, has := range []bool{true, false} {
		p, f, sess, _, e := crowlerEvent(t)
		dir := t.TempDir()
		sess.Config().CROWler.Images = dir
		// the fake CROWler's first Source is number 1
		name := screenshotName(1, site)
		if has {
			if err := os.WriteFile(filepath.Join(dir, name), []byte("\x89PNG\r\n\x1a\n"+"an image"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		f.site[site] = []map[string]any{fakePage(site, "Home")}
		j, why := newJob(p, e, time.Minute)
		j.run(context.Background())
		if len(*why) != 0 {
			t.Fatalf("the site was given back: %v", *why)
		}

		got := propertyValues(t, sess, urlEntity(t, sess, site), semantics.ScreenshotProperty)
		if marked := len(got) == 1 && got[0] == name; marked != has || j.shot != has {
			t.Errorf("a screenshot in the folder: %v; the page's property %v, the job's mark %v", has, got, j.shot)
		}
	}
}

// A page whose web object holds the page's own answer is stored from
// the HTML the browser built, as the built-in crawler stores a page it
// fetched, with the answer the browser got when its status is given. A page
// whose web object holds no answer of its own is stored with its title and
// links.
func TestJobStoresPagesFromTheirWebObjects(t *testing.T) {
	for name, status := range map[string]int{"no status is given": 0, "the status is given": 200} {
		p, f, sess, _, e := crowlerEvent(t)
		var logged bytes.Buffer
		sess.SetLog(slog.New(slog.NewTextHandler(&logged, nil)))
		wrap, moved := site+"wrap", site+"moved"
		f.site[site] = []map[string]any{fakePage(site, "Home", site+"app/orders"), fakePage(wrap, "Wrapped"),
			fakePage(site+"app/orders", "Orders"), fakePage(moved, "Moved")}
		headers := map[string]string{"server": "nginx", "date": "Fri, 18 Dec 2026 10:00:00 GMT"}
		f.kept[site] = []map[string]any{
			// the page's own answer, a script's, and a frame's from elsewhere
			// with what the detection rules found the page running
			detecting(fakeObject(site, signIn, []string{site + "late"}, fakeAnswer("Document", "HTTPS://www.example.com", status, headers),
				fakeAnswer("Script", "https://cdn.example.net/lib.js", status, nil),
				fakeAnswer("Document", "https://frames.example.net/embed", status, nil),
				// what the page's scripts asked for while the browser ran it
				fakeAnswer("XHR", "https://api.example.com/v1/orders?id=7", status, nil),
				fakeAnswer("Fetch", "https://api.example.com/v1/orders?id=8", status, nil)),
				map[string]any{"jquery": fakeLibrary("3.6.0", "jQuery.fn.jquery")}),
			// a page that frames another page of the site
			fakeObject(wrap, "<title>Framing</title>"+signIn, nil, fakeAnswer("Document", wrap, status, headers),
				fakeAnswer("Document", site, status, headers)),
			// an older object of the home page, one without a network log, and
			// one of a page that sent the browser to another
			fakeObject(site, "<title>Old</title>", nil, fakeAnswer("Document", site, status, headers)),
			fakeObject(site+"app/orders", signIn, nil),
			fakeObject(moved, signIn, nil, fakeAnswer("Document", site, status, headers)),
		}
		j, why := newJob(p, e, time.Minute)
		j.run(context.Background())
		if len(*why) != 0 {
			t.Fatalf("%s: the site was given back: %v", name, *why)
		}

		home := urlEntity(t, sess, site)
		if got := propertyValues(t, sess, home, semantics.FormProperty); !slices.Equal(got,
			[]string{"POST " + site + "session"}) {
			t.Errorf("%s: forms of the home page = %v", name, got)
		}
		if got := propertyValues(t, sess, home, semantics.LoginFormProperty); len(got) != 1 {
			t.Errorf("%s: login forms of the home page = %v", name, got)
		}
		if got := propertyValues(t, sess, home, semantics.UnpinnedScriptProperty); !slices.Equal(got,
			[]string{"https://cdn.example.net/lib.js"}) {
			t.Errorf("%s: unpinned scripts of the home page = %v", name, got)
		}
		if got := propertyValues(t, sess, home, semantics.LibraryProperty); !slices.Equal(got,
			[]string{"jquery 3.6.0"}) {
			t.Errorf("%s: libraries of the home page = %v", name, got)
		}
		files := related(t, sess, home, "file")
		if len(files) != 1 {
			t.Fatalf("%s: files of the home page = %v", name, files)
		}
		// the title is the CROWler's; the links are the HTML's, the
		// CROWler's, and the page's call, once and without its query
		if got := propertyValues(t, sess, files[0], "title"); !slices.Equal(got, []string{"Home"}) {
			t.Errorf("%s: title = %v", name, got)
		}
		var linked []string
		for _, ent := range related(t, sess, files[0], "contains") {
			if u, ok := ent.Asset.(*oamurl.URL); ok {
				linked = append(linked, u.Raw)
			}
		}
		slices.Sort(linked)
		if !slices.Equal(linked, []string{"https://api.example.com/v1/orders", site + "app/orders", site + "late"}) {
			t.Errorf("%s: links of the home page = %v", name, linked)
		}

		var answers []*oamurl.HTTPResponseProperty
		tags, _ := sess.DB().FindEntityTags(context.Background(), home, time.Time{}, "http_response")
		for _, tag := range tags {
			if r, ok := tag.Property.(*oamurl.HTTPResponseProperty); ok {
				answers = append(answers, r)
			}
		}
		if status == 0 {
			if len(answers) != 0 {
				t.Errorf("%s: an answer was stored without its status: %+v", name, answers)
			}
			if n := strings.Count(logged.String(), "gives no status for a page's answer"); n != 1 {
				t.Errorf("%s: the log says %d times that no status is given", name, n)
			}
		} else if len(answers) != 1 || answers[0].Status != 200 ||
			!slices.Equal(answers[0].Headers["Server"], []string{"nginx"}) || answers[0].Headers["Date"] != nil {
			t.Errorf("%s: the home page's answer = %+v", name, answers)
		}

		// a page that frames another is read as itself, and one whose own
		// answer is not known is stored with its title and links alone
		for u, want := range map[string]struct {
			title string
			forms int
		}{wrap: {"Wrapped", 1}, site + "app/orders": {"Orders", 0}, moved: {"Moved", 0}} {
			ent := urlEntity(t, sess, u)
			if got := propertyValues(t, sess, ent, semantics.FormProperty); len(got) != want.forms {
				t.Errorf("%s: forms of %s = %v", name, u, got)
			}
			if files := related(t, sess, ent, "file"); len(files) != 1 ||
				!slices.Equal(propertyValues(t, sess, files[0], "title"), []string{want.title}) {
				t.Errorf("%s: files of %s = %v", name, u, files)
			}
		}
		// the log counts the page read, and what the CROWler gave of the pages
		for _, want := range []string{"pages_read=2", "calls=1", "objects.given=5", "objects.html=5", "objects.log=4",
			"objects.odd=0"} {
			if !strings.Contains(logged.String(), want) {
				t.Errorf("%s: the log lacks %s: %s", name, want, logged.String())
			}
		}
	}
}

// What a CROWler does not give of its pages is said in the log once a
// session, with the setting of the CROWler's that keeps it when one does.
func TestJobSaysWhatTheCROWlerDoesNotKeep(t *testing.T) {
	doc := fakeAnswer("Document", site, 0, nil)
	for want, objects := range map[string][]map[string]any{
		"crawler.collect_html":   {fakeObject(site, "", nil, doc)},
		"crawler.collect_events": {fakeObject(site, signIn, nil)},
		// no web objects at all, and one with a value of another type
		pathObjects + " route":            nil,
		"left out: html is a JSON number": {{"html": 7, "details": map[string]any{}}},
	} {
		p, f, sess, _, e := crowlerEvent(t)
		var logged bytes.Buffer
		sess.SetLog(slog.New(slog.NewTextHandler(&logged, nil)))
		f.site[site] = []map[string]any{fakePage(site, "Home")}
		f.kept[site] = objects
		for range 2 {
			j, why := newJob(p, e, time.Minute)
			j.run(context.Background())
			if len(*why) != 0 {
				t.Fatalf("%s: the site was given back: %v", want, *why)
			}
		}
		if n := strings.Count(logged.String(), want); n != 1 {
			t.Errorf("%s is named %d times in the log: %s", want, n, logged.String())
		}
	}
}

// A site the CROWler cannot crawl goes back to the built-in crawler, with
// why, and its Source is removed all the same.
func TestJobGivesASiteBack(t *testing.T) {
	for name, tc := range map[string]struct {
		prepare func(f *fakeCROWler)
		wait    time.Duration
		want    string
		removed int
	}{
		"the crawl ends as an error": {func(f *fakeCROWler) { f.endAs = "error" }, time.Minute,
			"ended as error: the browser did not start", 1},
		"the crawl reads nothing": {func(*fakeCROWler) {}, time.Minute, "read no page", 1},
		"the crawl does not finish": {func(f *fakeCROWler) { f.finishAfter = 0 }, 40 * time.Millisecond,
			"did not finish within", 1},
		"a source Amass did not add": {func(f *fakeCROWler) {
			f.sources[site] = &fakeSource{id: 77, url: site, state: "completed"}
		}, time.Minute, "Amass did not add", 0},
	} {
		p, f, _, _, e := crowlerEvent(t)
		tc.prepare(f)
		j, why := newJob(p, e, tc.wait)
		j.run(context.Background())

		if len(*why) != 1 || !strings.Contains((*why)[0], tc.want) {
			t.Errorf("%s: given back for %v, want %q", name, *why, tc.want)
		}
		if len(f.removed) != tc.removed {
			t.Errorf("%s: removed %v", name, f.removed)
		}
		if name == "a source Amass did not add" && (len(f.added) != 0 || len(f.sources) != 1) {
			t.Errorf("%s: the owner's source was touched: added %v, left %v", name, f.added, f.sources)
		}
	}
}

// A site whose protection sent the CROWler's browser a challenge in place of
// a page is given back: the challenge is not stored as the page, and the
// built-in crawler, a plain client, may be answered with the site.
func TestJobGivesBackASiteThatSentAChallenge(t *testing.T) {
	p, f, sess, _, e := crowlerEvent(t)
	var logged bytes.Buffer
	sess.SetLog(slog.New(slog.NewTextHandler(&logged, nil)))
	const challenge = `<html><head><title>Just a moment...</title></head><body>
<a href="https://protection.example.net/privacy">Privacy</a></body></html>`
	f.site[site] = []map[string]any{fakePage(site, "Just a moment...", "https://protection.example.net/privacy")}
	f.kept[site] = []map[string]any{fakeObject(site, challenge, nil,
		fakeAnswer("Document", site, 0, map[string]string{"cf-mitigated": "challenge", "server": "edge"}))}
	j, why := newJob(p, e, time.Minute)
	j.run(context.Background())

	if len(*why) != 1 || !strings.Contains((*why)[0], "a challenge in place of 1 of its pages") {
		t.Errorf("given back for %v", *why)
	}
	if strings.Contains(logged.String(), "site crawled by the CROWler") || len(f.removed) != 1 {
		t.Errorf("logged %s, removed %v", logged.String(), f.removed)
	}
	if ents, _ := sess.DB().FindEntitiesByContent(context.Background(), oam.URL, time.Time{}, 0, dbt.ContentFilters{
		"url": "https://protection.example.net/privacy"}); len(ents) != 0 {
		t.Error("a link of the challenge was stored")
	}
}

// errorPage is a page as a browser draws one for a site it could not read.
const errorPage = `<html><head><title>Privacy error</title></head><body>
<a href="https://browser.example.net/help">Learn more</a></body></html>`

// A site whose certificate the CROWler's browser refuses, or that it cannot
// reach, is given back: what the CROWler holds is the browser's own error
// page, so neither it nor the image taken of it is stored as the site's.
func TestJobGivesBackASiteTheBrowserGotNoAnswerFrom(t *testing.T) {
	for failure, want := range map[string]string{"tls": "refused the site's certificate",
		"dns": "could not find the site's address", "": "got no answer from the site"} {
		p, f, sess, _, e := crowlerEvent(t)
		dir := t.TempDir()
		sess.Config().CROWler.Images = dir
		if err := os.WriteFile(filepath.Join(dir, screenshotName(1, site)), []byte("an image"), 0o600); err != nil {
			t.Fatal(err)
		}
		f.site[site] = []map[string]any{fakePage(site, "Privacy error", "https://browser.example.net/help")}
		f.kept[site] = []map[string]any{unanswered(fakeObject(site, errorPage, nil), failure)}
		j, why := newJob(p, e, time.Minute)
		j.run(context.Background())

		if len(*why) != 1 || !strings.Contains((*why)[0], want) {
			t.Errorf("%q: given back for %v, want %q", failure, *why, want)
		}
		if len(f.removed) != 1 {
			t.Errorf("%q: the source was left with the CROWler", failure)
		}
		home := urlEntity(t, sess, site)
		if files := related(t, sess, home, "file"); len(files) != 0 {
			t.Errorf("%q: the error page was stored: %v", failure, files)
		}
		if got := propertyValues(t, sess, home, semantics.ScreenshotProperty); len(got) != 0 || j.shot {
			t.Errorf("%q: the start page was marked with %v", failure, got)
		}
		if ents, _ := sess.DB().FindEntitiesByContent(context.Background(), oam.URL, time.Time{}, 0, dbt.ContentFilters{
			"url": "https://browser.example.net/help"}); len(ents) != 0 {
			t.Errorf("%q: a link of the error page was stored", failure)
		}
	}
}

// A page the browser got no answer for is left out alone: the site's other
// pages are stored, and the site stays the CROWler's. An answer that the
// network log holds counts whatever the outcome says.
func TestJobLeavesOutAPageTheBrowserGotNoAnswerFor(t *testing.T) {
	p, f, sess, _, e := crowlerEvent(t)
	const about, down = site + "about", site + "down"
	f.site[site] = []map[string]any{fakePage(site, "Home"), fakePage(about, "About"), fakePage(down, "Privacy error")}
	f.kept[site] = []map[string]any{
		unanswered(fakeObject(site, "<html><title>Home</title></html>", nil, fakeAnswer("Document", site, 200, nil)), ""),
		fakeObject(about, "<html><title>About</title></html>", nil, fakeAnswer("Document", about, 200, nil)),
		unanswered(fakeObject(down, errorPage, nil), ""),
	}
	j, why := newJob(p, e, time.Minute)
	j.run(context.Background())

	if len(*why) != 0 {
		t.Fatalf("the site was given back: %v", *why)
	}
	for u, want := range map[string]int{site: 1, about: 1, down: 0} {
		if files := related(t, sess, urlEntity(t, sess, u), "file"); len(files) != want {
			t.Errorf("files of %s = %v, want %d", u, files, want)
		}
	}
	if len(j.unanswered) != 1 {
		t.Errorf("unanswered = %v", j.unanswered)
	}
}

// A crawl that a time limit stopped, Amass's wait or the CROWler's own, read
// pages until then: they are stored and the site is not given back. A crawl
// that ended for another reason is given back as before.
func TestJobKeepsWhatATimeLimitedCrawlRead(t *testing.T) {
	for name, tc := range map[string]struct {
		prepare func(f *fakeCROWler)
		wait    time.Duration
		stopped string // in the log's stopped value; "" for a site given back
	}{
		"the wait runs out": {func(f *fakeCROWler) { f.finishAfter = 0 }, 40 * time.Millisecond,
			"did not finish within"},
		"the CROWler's own time limit": {func(f *fakeCROWler) { f.endAs, f.endWith = "error", "timeout during crawling" },
			time.Minute, "ended as error: timeout during crawling"},
		"a cancelled crawl": {func(f *fakeCROWler) { f.endAs = "cancelled" }, time.Minute, "ended as cancelled"},
		"another error":     {func(f *fakeCROWler) { f.endAs = "error" }, time.Minute, ""},
	} {
		p, f, sess, _, e := crowlerEvent(t)
		var logged bytes.Buffer
		sess.SetLog(slog.New(slog.NewTextHandler(&logged, nil)))
		f.site[site] = []map[string]any{fakePage(site, "Home", site+"about"), fakePage(site+"about", "About")}
		tc.prepare(f)
		j, why := newJob(p, e, tc.wait)
		j.run(context.Background())

		if len(f.removed) != 1 {
			t.Errorf("%s: removed %v", name, f.removed)
		}
		if tc.stopped == "" {
			if len(*why) != 1 || strings.Contains(logged.String(), "site crawled by the CROWler") {
				t.Errorf("%s: given back for %v, logged %s", name, *why, logged.String())
			}
			continue
		}
		if len(*why) != 0 {
			t.Errorf("%s: the site was given back: %v", name, *why)
		}
		if len(related(t, sess, urlEntity(t, sess, site), "file")) != 1 ||
			len(related(t, sess, urlEntity(t, sess, site+"about"), "file")) != 1 {
			t.Errorf("%s: the pages read before the limit were not stored", name)
		}
		for _, want := range []string{"site crawled by the CROWler", "pages=2", "stopped=", tc.stopped} {
			if !strings.Contains(logged.String(), want) {
				t.Errorf("%s: the log lacks %q: %s", name, want, logged.String())
			}
		}
	}
}

// The wait bounds a crawl from when the CROWler begins it: the time a site
// waits its turn in the CROWler's own queue does not count, and the log
// tells the two apart.
func TestJobWaitCountsFromTheCrawlsStart(t *testing.T) {
	p, f, sess, _, e := crowlerEvent(t)
	var logged bytes.Buffer
	sess.SetLog(slog.New(slog.NewTextHandler(&logged, nil)))
	f.site[site] = []map[string]any{fakePage(site, "Home", site+"about")}
	// queued for longer than the wait, then crawled in a moment
	const wait = 150 * time.Millisecond
	f.startAfter = int(2 * wait / pollEvery)
	start := time.Now()
	j, why := newJob(p, e, wait)
	j.run(context.Background())

	if len(*why) != 0 {
		t.Fatalf("given back after %s in the queue: %v", time.Since(start), *why)
	}
	if j.queued < wait {
		t.Errorf("queued = %s, though the site waited its turn for longer than the wait of %s", j.queued, wait)
	}
	for _, want := range []string{"site crawled by the CROWler", "pages=1", "queued=", "took="} {
		if !strings.Contains(logged.String(), want) {
			t.Errorf("the log lacks %q: %s", want, logged.String())
		}
	}
}

// Every site is handed over as soon as it is found: the CROWler queues them
// itself. With options.crowler sites set, the session keeps no more than
// that many with the CROWler at once.
func TestTakeHandsSitesOverAtOnce(t *testing.T) {
	for name, tc := range map[string]struct{ sites, held int }{"no cap": {0, 2}, "a cap of one": {1, 1}} {
		p, f, sess, _, e := crowlerEvent(t)
		sess.Config().CROWler.Sites = tc.sites
		f.mu.Lock()
		f.finishAfter = 0 // no crawl finishes until the test lets it
		f.mu.Unlock()
		for _, host := range []string{"www.example.com", "app.example.com"} {
			if !p.Take(e, host, func(string) {}) {
				t.Fatalf("%s: %s was not taken", name, host)
			}
		}
		added := func() int {
			f.mu.Lock()
			defer f.mu.Unlock()
			return len(f.added)
		}
		for deadline := time.Now().Add(5 * time.Second); added() < tc.held; {
			if time.Now().After(deadline) {
				t.Fatalf("%s: the CROWler was given %d sites, want %d", name, added(), tc.held)
			}
			time.Sleep(2 * time.Millisecond)
		}
		// with a cap, the second site waits here for the first to finish
		time.Sleep(50 * time.Millisecond)
		if n := added(); n != tc.held {
			t.Errorf("%s: the CROWler holds %d sites with none finished, want %d", name, n, tc.held)
		}

		f.mu.Lock()
		f.finishAfter = 1
		f.mu.Unlock()
		for deadline := time.Now().Add(5 * time.Second); sess.Stats().Background() != 0; {
			if time.Now().After(deadline) {
				t.Fatalf("%s: the jobs did not finish", name)
			}
			time.Sleep(5 * time.Millisecond)
		}
		if n := added(); n != 2 {
			t.Errorf("%s: the CROWler was given %d sites in all, want 2", name, n)
		}
	}
}

// A site the CROWler has not begun when the run has had nothing left but
// background work for its hold goes back to the built-in crawler, and its
// Source is removed.
func TestTakeGivesBackASiteNotBegunWhenTheRunIsHeld(t *testing.T) {
	p, f, sess, _, e := crowlerEvent(t)
	none := time.Duration(0)
	sess.Config().BackgroundHold = &none
	f.mu.Lock()
	f.startAfter = 1 << 30 // its turn never comes
	f.mu.Unlock()

	var mu sync.Mutex
	var why []string
	if !p.Take(e, "www.example.com", func(w string) {
		mu.Lock()
		defer mu.Unlock()
		why = append(why, w)
	}) {
		t.Fatal("the site was not taken")
	}
	for deadline := time.Now().Add(5 * time.Second); sess.Stats().Background() != 0; {
		if time.Now().After(deadline) {
			t.Fatal("the job did not finish")
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(why) != 1 || !strings.Contains(why[0], "had not begun its crawl") || len(f.removed) != 1 {
		t.Errorf("given back for %v, removed %v", why, f.removed)
	}
}

// A Source Amass added in a run that ended early is removed before the site
// is handed over again, so the pages read are the new crawl's.
func TestJobReplacesItsOwnStaleSource(t *testing.T) {
	p, f, _, _, e := crowlerEvent(t)
	f.site[site] = []map[string]any{fakePage(site, "Home")}
	f.sources[site] = &fakeSource{id: 5, url: site, state: "completed", ours: true,
		pages: []map[string]any{fakePage(site+"old", "Old")}}
	f.next = 5
	j, why := newJob(p, e, time.Minute)
	j.run(context.Background())

	if len(*why) != 0 || len(f.removed) != 2 || len(f.added) != 1 {
		t.Errorf("given back %v, removed %v, added %d", *why, f.removed, len(f.added))
	}
}

// The CROWler is used only when options.crowler can be used, its account is
// stored and it answers as ready; anything else leaves the built-in crawler
// crawling, and never fails.
func TestReady(t *testing.T) {
	p, _, _, _, e := crowlerEvent(t)
	if !p.Ready(e) {
		t.Fatal("a configured, ready CROWler is not used")
	}

	for name, spoil := range map[string]func(f *fakeCROWler, cfg *config.Config){
		"no section":         func(_ *fakeCROWler, cfg *config.Config) { cfg.CROWler = nil },
		"turned off":         func(_ *fakeCROWler, cfg *config.Config) { cfg.CROWler.Off = true },
		"a section in error": func(_ *fakeCROWler, cfg *config.Config) { cfg.CROWler.Problem = "url is not set" },
		"no account":         func(_ *fakeCROWler, cfg *config.Config) { cfg.DataSrcConfigs = nil },
		"a refused account":  func(f *fakeCROWler, _ *config.Config) { f.pass = "another" },
		"not ready":          func(f *fakeCROWler, _ *config.Config) { f.ready = false },
		"a passive session":  func(_ *fakeCROWler, cfg *config.Config) { cfg.Active = false },
		"an address not served": func(_ *fakeCROWler, cfg *config.Config) {
			cfg.CROWler.URL = "https://nothing.example.com"
		},
	} {
		p, f, sess, _, e := crowlerEvent(t)
		spoil(f, sess.Config())
		if p.Ready(e) {
			t.Errorf("%s: the CROWler is used", name)
		}
		if p.Take(e, "www.example.com", func(string) {}) {
			t.Errorf("%s: a site was taken", name)
		}
		if len(f.added) != 0 {
			t.Errorf("%s: a site was handed over", name)
		}
	}
}

// A CROWler that was down is asked again once its answer is old, and used
// when it has come up.
func TestReadyAsksAgain(t *testing.T) {
	old := readyFor
	readyFor = 20 * time.Millisecond
	t.Cleanup(func() { readyFor = old })

	p, f, _, _, e := crowlerEvent(t)
	f.mu.Lock()
	f.ready = false
	f.mu.Unlock()
	if p.Ready(e) {
		t.Fatal("a CROWler that is down is used")
	}
	f.mu.Lock()
	f.ready = true
	f.mu.Unlock()
	if p.Ready(e) {
		t.Error("the answer was not kept for its time")
	}
	time.Sleep(30 * time.Millisecond)
	if !p.Ready(e) {
		t.Error("a CROWler that came up is not used")
	}
}

// Take queues the site and returns at once; its pages arrive in the
// background.
func TestTakeCrawlsInTheBackground(t *testing.T) {
	p, f, sess, _, e := crowlerEvent(t)
	f.site[site] = []map[string]any{fakePage(site, "Home", site+"about")}
	if !p.Take(e, "WWW.example.com",
		func(why string) { t.Errorf("given back: %s", why) }) {
		t.Fatal("the site was not taken")
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(related(t, sess, urlEntity(t, sess, site), "file")) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the pages were not stored")
		}
		time.Sleep(5 * time.Millisecond)
	}
	for sess.Stats().Background() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the job did not finish")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
