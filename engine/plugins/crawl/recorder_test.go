// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"context"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/amass/v6/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamfile "github.com/owasp-amass/open-asset-model/file"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

// What another crawler read is stored as the built-in crawler's pages are,
// under its own name. A page it gives neither HTML nor an answer for is
// stored with its title and links alone.
func TestRecorderStoresRenderedPages(t *testing.T) {
	sess, d, e := webEvent(t)
	src := &et.Source{Name: "Renderer", Confidence: 90}
	rec := NewRecorder(e, "Renderer", src, "WWW.example.com")

	if !rec.Page(context.Background(), Rendered{URL: "https://www.example.com/app", Title: " Console ",
		ContentType: "text/html; charset=utf-8", Links: []string{"https://www.example.com/app/users",
			"https://shop.example.com/", "https://www.example.com/files/plan.pdf"}}) {
		t.Fatal("the page was not stored")
	}
	for _, left := range []Rendered{{URL: "https://other.example.com/"}, {URL: "not a url"},
		{URL: "https://www.example.com/" + strings.Repeat("a", 5000)}} {
		if rec.Page(context.Background(), left) {
			t.Errorf("%q was stored", left.URL[:min(len(left.URL), 40)])
		}
	}
	// a kind that is no media type is not written as one
	if !rec.Page(context.Background(), Rendered{URL: "https://www.example.com/feed", ContentType: "feed"}) {
		t.Fatal("the second page was not stored")
	}
	if st := rec.Done(); st.Pages != 2 || st.Links != 3 || st.Answers != 0 || st.Read != 0 {
		t.Errorf("stored = %+v", st)
	}

	page := urlEntity(t, sess, "https://www.example.com/app")
	files := related(t, sess, page, "file")
	if len(files) != 1 || files[0].Asset.(*oamfile.File).Type != "text/html" {
		t.Fatalf("files = %v", files)
	}
	tags, _ := sess.DB().FindEntityTags(context.Background(), files[0], time.Time{}, "title")
	if len(tags) != 1 || tags[0].Property.(*oamgen.SimpleProperty).PropertyValue != "Console" {
		t.Errorf("title = %v", tags)
	}
	var linked []string
	for _, ent := range related(t, sess, files[0], "contains") {
		if u, ok := ent.Asset.(*oamurl.URL); ok {
			linked = append(linked, u.Raw)
		}
	}
	if len(linked) != 3 {
		t.Errorf("links = %v", linked)
	}
	if r := responses(t, sess, page); len(r) != 0 {
		t.Errorf("an answer was stored that nobody saw: %v", r)
	}
	feed := related(t, sess, urlEntity(t, sess, "https://www.example.com/feed"), "file")
	if len(feed) != 1 || feed[0].Asset.(*oamfile.File).Type != "" {
		t.Errorf("feed file = %v", feed)
	}
	// the document and the other host in scope are handed on
	names := d.Names()
	if !slices.Contains(names, "https://www.example.com/files/plan.pdf") || !slices.Contains(names, "shop.example.com") {
		t.Errorf("handed on = %v", names)
	}
}

// A page of the site is marked with the screenshot a browser took of it, by
// the image's file name; a value that is no screenshot's file name, and a
// page of another host, are not marked.
func TestRecorderMarksAPageWithItsScreenshot(t *testing.T) {
	ctx := context.Background()
	sess, _, e := webEvent(t)
	rec := NewRecorder(e, "Renderer", &et.Source{Name: "Renderer", Confidence: 90}, "www.example.com")
	name := "s12-" + strings.Repeat("0f", 32) + ".png"

	if !rec.Screenshot(ctx, "https://www.example.com/", name) {
		t.Fatal("the page was not marked")
	}
	for _, left := range [][2]string{{"https://www.example.com/", "../" + name}, {"https://www.example.com/", "home.png"},
		{"https://www.example.com/", ""}, {"https://other.example.com/", name}, {"not a url", name}} {
		if rec.Screenshot(ctx, left[0], left[1]) {
			t.Errorf("%q was marked with %q", left[0], left[1])
		}
	}
	tags, _ := sess.DB().FindEntityTags(ctx, urlEntity(t, sess, "https://www.example.com/"), time.Time{},
		semantics.ScreenshotProperty)
	if len(tags) != 1 || tags[0].Property.(*oamgen.SimpleProperty).PropertyValue != name {
		t.Errorf("the page's screenshot property = %v", tags)
	}
}

// A challenge that a site's protection sent in a page's place is not the
// page: nothing of it is stored, and it is counted.
func TestRecorderLeavesOutAChallenge(t *testing.T) {
	ctx := context.Background()
	sess, _, e := webEvent(t)
	rec := NewRecorder(e, "Renderer", &et.Source{Name: "Renderer", Confidence: 90}, "www.example.com")

	const challenge = `<html><head><title>Just a moment...</title></head><body>
<a href="https://protection.example.net/privacy">Privacy</a></body></html>`
	if rec.Page(ctx, Rendered{URL: "https://www.example.com/", Title: "Just a moment...", HTML: []byte(challenge),
		ContentType: "text/html", Headers: map[string][]string{"Cf-Mitigated": {"Challenge"}, "Server": {"edge"}}}) {
		t.Error("a challenge was stored as the page")
	}
	if !rec.Page(ctx, Rendered{URL: "https://www.example.com/about", Title: "About",
		Headers: map[string][]string{"Server": {"edge"}}}) {
		t.Error("a page with an ordinary answer was not stored")
	}
	if st := rec.Done(); st.Pages != 1 || st.Challenged != 1 || st.Links != 0 {
		t.Errorf("stored %+v, want one page and one challenge", st)
	}
	if ents, _ := sess.DB().FindEntitiesByContent(ctx, oam.URL, time.Time{}, 0, dbt.ContentFilters{
		"url": "https://protection.example.net/privacy"}); len(ents) != 0 {
		t.Error("a link of the challenge was stored")
	}
}

// A page that lists its publisher's subprocessors names each as an
// Organization (URL --subprocessor--> Organization); a page that does not
// say it is such a list names none, whatever its tables hold.
func TestRecorderStoresSubprocessors(t *testing.T) {
	ctx := context.Background()
	sess, _, e := webEvent(t)
	rec := NewRecorder(e, "Renderer", &et.Source{Name: "Renderer", Confidence: 90}, "www.example.com")

	for _, pg := range []Rendered{
		{URL: "https://www.example.com/legal/subprocessors", Title: "Sub-processors | Acme",
			HTML: []byte(subprocessorPage), Status: http.StatusOK, ContentType: "text/html"},
		{URL: "https://www.example.com/partners", Title: "Partners", HTML: []byte(subprocessorPage),
			Status: http.StatusOK, ContentType: "text/html"},
	} {
		if !rec.Page(ctx, pg) {
			t.Fatalf("%s was not stored", pg.URL)
		}
	}

	names := func(raw string) []string {
		var out []string
		edges, err := sess.DB().OutgoingEdges(ctx, urlEntity(t, sess, raw), time.Time{}, semantics.SubprocessorRelation)
		if err != nil {
			return nil
		}
		for _, edge := range edges {
			to, err := sess.DB().FindEntityById(ctx, edge.ToEntity.ID)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, to.Asset.(*oamorg.Organization).Name)
		}
		sort.Strings(out)
		return out
	}
	// the shared Organization path stores each name's key
	want := []string{semantics.OrgNameKey("Acme Cloud, Inc."), semantics.OrgNameKey("Example Mail Ltd.")}
	sort.Strings(want)
	if got := names("https://www.example.com/legal/subprocessors"); !slices.Equal(got, want) {
		t.Errorf("subprocessors = %q, want %q", got, want)
	}
	if got := names("https://www.example.com/partners"); len(got) != 0 {
		t.Errorf("a page that is no subprocessor list named %q", got)
	}
}

// A page another crawler read in a browser, given with its HTML and the
// answer the browser got, is stored as a page the built-in crawler fetched:
// the answer on its URL, and what the HTML holds.
func TestRecorderReadsRenderedHTML(t *testing.T) {
	ctx := context.Background()
	sess, _, e := webEvent(t)
	src := &et.Source{Name: "Renderer", Confidence: 90}
	rec := NewRecorder(e, "Renderer", src, "www.example.com")

	const html = `<html><head><title>Sign in</title><meta name="generator" content="Example CMS 4.2">
<link rel="canonical" href="https://www.example.com/login">
<script src="https://cdn.example.net/lib.js?sid=8f2c"></script></head><body>
<form action="/session" method="post"><input type="password" name="p"></form>
<a href="/help">Help</a> <a href="mailto:support@example.com">Mail</a> <a href="tel:+13155550100">Call</a>
</body></html>`
	if !rec.Page(ctx, Rendered{URL: "https://www.example.com/signin", HTML: []byte(html), Status: http.StatusOK,
		ContentType: "text/html", Headers: map[string][]string{"Server": {"nginx"}, "Date": {"Fri, 18 Dec 2026"}},
		Links: []string{"https://www.example.com/help", "https://www.example.com/late#top", "mailto:x@example.com"},
		// what the page asked for while the browser ran it: a call, twice
		// with other queries, and a script that its HTML does not name
		Calls: []string{"https://api.example.com/v1/items?page=1&t=1766000000", "https://api.example.com/v1/items?page=2",
			"data:text/plain,x"},
		Scripts: []string{"https://cdn.example.net/lib.js", "https://tags.example.net/late.js?random=1798865954430#x"},
		// what the browser found the page running: two libraries, one of
		// them twice, and two that are no key and version
		Libraries: []Library{{Key: "jquery", Version: "3.6.0"}, {Key: "Bootstrap", Version: "4.6.2"},
			{Key: "jquery", Version: "3.6.0"}, {Key: "jquery", Version: "latest"}, {Key: "", Version: "1.0"}}}) {
		t.Fatal("the page was not stored")
	}
	// an answer that is no 200 is stored as the answer alone
	if !rec.Page(ctx, Rendered{URL: "https://www.example.com/gone", HTML: []byte(html), Status: http.StatusNotFound}) {
		t.Fatal("the missing page's answer was not stored")
	}
	// HTML is not read past the crawler's own limits: a page that is no
	// HTML page, and one longer than the crawler reads
	if !rec.Page(ctx, Rendered{URL: "https://www.example.com/plan", HTML: []byte(html), Status: http.StatusOK,
		ContentType: "application/pdf"}) {
		t.Fatal("the document's page was not stored")
	}
	long := append([]byte(html), make([]byte, semantics.Crawler().MaxBytes)...)
	if !rec.Page(ctx, Rendered{URL: "https://www.example.com/long", HTML: long, Title: "Long"}) {
		t.Fatal("the long page was not stored")
	}
	if st := rec.Done(); st.Pages != 3 || st.Read != 1 || st.Answers != 3 || st.Links != 4 || st.Calls != 1 ||
		st.Libraries != 2 || st.Products != 3 {
		t.Errorf("stored = %+v", st)
	}
	// the software the page names is the site's service's: the server its
	// answer names and the libraries it ran, each as its product under its
	// CPE name and, with a version, as its release too. Its
	// generator names no product the catalog knows, and stays a property.
	var uses []string
	for _, ent := range related(t, sess, e.Entity, "product_used") {
		uses = append(uses, ent.Asset.Key())
	}
	slices.Sort(uses)
	if want := []string{"Bootstrap 4.6.2", "cpe:2.3:a:f5:nginx", "cpe:2.3:a:getbootstrap:bootstrap",
		"cpe:2.3:a:jquery:jquery", "jQuery 3.6.0"}; !slices.Equal(uses, want) {
		t.Errorf("the service uses %v, want %v", uses, want)
	}

	page := urlEntity(t, sess, "https://www.example.com/signin")
	if r := responses(t, sess, page); len(r) != 1 || r[0].StatusCode != http.StatusOK || r[0].DataSource != "Renderer" ||
		!slices.Equal(r[0].Headers["Server"], []string{"nginx"}) || r[0].Headers["Date"] != nil {
		t.Errorf("the page's answer = %+v", r)
	}
	for name, want := range map[string]string{semantics.FormProperty: "POST https://www.example.com/session",
		semantics.LoginFormProperty:      "https://www.example.com/session",
		semantics.UnpinnedScriptProperty: "https://cdn.example.net/lib.js",
		semantics.GeneratorProperty:      "Example CMS 4.2",
		semantics.CanonicalProperty:      "https://www.example.com/login"} {
		tags, _ := sess.DB().FindEntityTags(ctx, page, time.Time{}, name)
		if len(tags) != 1 || tags[0].Property.(*oamgen.SimpleProperty).PropertyValue != want {
			t.Errorf("%s tags = %v, want %s", name, tags, want)
		}
	}
	var libraries []string
	libs, _ := sess.DB().FindEntityTags(ctx, page, time.Time{}, semantics.LibraryProperty)
	for _, tag := range libs {
		libraries = append(libraries, tag.Property.(*oamgen.SimpleProperty).PropertyValue)
	}
	slices.Sort(libraries)
	if !slices.Equal(libraries, []string{"bootstrap 4.6.2", "jquery 3.6.0"}) {
		t.Errorf("libraries = %v", libraries)
	}
	files := related(t, sess, page, "file")
	if len(files) != 1 {
		t.Fatalf("files = %v", files)
	}
	tags, _ := sess.DB().FindEntityTags(ctx, files[0], time.Time{}, "title")
	if len(tags) != 1 || tags[0].Property.(*oamgen.SimpleProperty).PropertyValue != "Sign in" {
		t.Errorf("title = %v", tags)
	}
	var linked, scripts []string
	contacts := 0
	for _, ent := range related(t, sess, files[0], "contains") {
		switch a := ent.Asset.(type) {
		case *oamurl.URL:
			linked = append(linked, a.Raw)
		case *oamfile.File:
			scripts = append(scripts, a.URL)
		default:
			contacts++
		}
	}
	sort.Strings(linked)
	// the HTML's links (a link element's too, as for a page fetched here) and
	// the crawler's own, each once, without its fragment
	// and the page's call, once, without its query
	if !slices.Equal(linked, []string{"https://api.example.com/v1/items", "https://www.example.com/help",
		"https://www.example.com/late", "https://www.example.com/login"}) {
		t.Errorf("links = %v", linked)
	}
	// the script the HTML names, once, and the one loaded at run time
	sort.Strings(scripts)
	if !slices.Equal(scripts, []string{"https://cdn.example.net/lib.js", "https://tags.example.net/late.js"}) {
		t.Errorf("scripts = %v", scripts)
	}
	// the address of the mailto: link and the number of the tel: link
	if contacts != 2 {
		t.Errorf("contacts = %d, want 2", contacts)
	}

	gone := urlEntity(t, sess, "https://www.example.com/gone")
	if r := responses(t, sess, gone); len(r) != 1 || r[0].StatusCode != http.StatusNotFound {
		t.Errorf("the missing page's answer = %+v", r)
	}
	if f := related(t, sess, gone, "file"); len(f) != 0 {
		t.Errorf("a page that was not found was stored as a File: %v", f)
	}
	for _, raw := range []string{"https://www.example.com/plan", "https://www.example.com/long"} {
		ent := urlEntity(t, sess, raw)
		if tags, _ := sess.DB().FindEntityTags(ctx, ent, time.Time{}, semantics.FormProperty); len(tags) != 0 {
			t.Errorf("%s: HTML past the crawler's limits was read: %v", raw, tags)
		}
		if f := related(t, sess, ent, "file"); len(f) != 1 {
			t.Errorf("%s: files = %v", raw, f)
		}
	}
}

// The scripts the stored pages load and the addresses they called for data
// are asked by the crawler itself, each once (a call as the page first made
// it), on hosts in scope and as the host's robots.txt allows; what an
// answer discloses is stored on its address (a call's has no query), and no
// more are asked than the catalog's limits.
func TestRecorderReadsTheScriptsAndCallsOfItsPages(t *testing.T) {
	ctx := context.Background()
	sess, _, e := webEvent(t)
	var mu sync.Mutex
	asked := map[string]int{}
	answer := func(contentType, body string) func(http.ResponseWriter, *http.Request) {
		return func(rw http.ResponseWriter, r *http.Request) {
			mu.Lock()
			asked[r.Host+r.URL.RequestURI()]++
			mu.Unlock()
			rw.Header().Set("Content-Type", contentType)
			_, _ = io.WriteString(rw, body)
		}
	}
	const leak = `{"upload":"https://files.example.com/a.bin?X-Amz-Credential=ASIAY34FZKBOKMUTVV7A%2F20261128%2Fus-east-1"}`
	sess.Web().Handle("GET www.example.com/robots.txt", answer("text/plain", "User-agent: *\nDisallow: /private/\n"))
	sess.Web().Handle("GET www.example.com/api/config", answer("application/json; charset=utf-8", leak))
	sess.Web().Handle("GET www.example.com/api/page", answer("text/html", leak))
	sess.Web().Handle("GET www.example.com/private/keys", answer("application/json", leak))
	sess.Web().Handle("GET www.example.com/app.js", answer("text/javascript", "var settings = "+leak+";"))
	sess.Web().Handle("GET api.example.com/robots.txt", func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNotFound)
	})
	sess.Web().Handle("GET api.example.com/v1/items", answer("application/json", `{"items":[]}`))
	sess.Web().Handle("GET cdn.example.net/data.json", answer("application/json", leak))
	sess.Web().Handle("GET cdn.example.net/lib.js", answer("text/javascript", "var settings = "+leak+";"))

	const html = `<title>Home</title><script src="/app.js?v=3"></script><script src="https://cdn.example.net/lib.js"></script>`
	rec := NewRecorder(e, "Renderer", &et.Source{Name: "Renderer", Confidence: 90}, "www.example.com")
	if !rec.Page(ctx, Rendered{URL: "https://www.example.com/", Title: "Home", Status: http.StatusOK,
		ContentType: "text/html", HTML: []byte(html),
		Calls: []string{"/api/config?v=7", "/api/config?v=8", "/api/page", "/private/keys",
			"https://api.example.com/v1/items?page=1", "https://cdn.example.net/data.json",
			"http://www.example.com/plain", "data:text/plain,x"}}) {
		t.Fatal("the page was not stored")
	}
	if n := rec.ReadCalls(ctx); n != 3 {
		t.Errorf("%d answers read, want 3", n)
	}
	if st := rec.Done(); st.CallsRead != 2 || st.ScriptsRead != 1 {
		t.Errorf("stored = %+v", st)
	}

	mu.Lock()
	defer mu.Unlock()
	for at, want := range map[string]int{
		"www.example.com/api/config?v=7":  1, // as the page first asked it
		"www.example.com/api/config?v=8":  0,
		"www.example.com/api/page":        1, // asked, and not read: a page
		"www.example.com/private/keys":    0, // robots.txt
		"api.example.com/v1/items?page=1": 1, // another host in scope
		"cdn.example.net/data.json":       0, // out of scope
		"www.example.com/plain":           0, // not HTTPS
		"www.example.com/app.js?v=3":      1, // a script of the site
		"cdn.example.net/lib.js":          0, // a script from out of scope
	} {
		if asked[at] != want {
			t.Errorf("%s was asked %d times, want %d", at, asked[at], want)
		}
	}
	for _, raw := range []string{"https://www.example.com/api/config", "https://www.example.com/app.js?v=3"} {
		if found := related(t, sess, urlEntity(t, sess, raw), "discloses"); len(found) == 0 {
			t.Errorf("what the answer of %s discloses was not stored on it", raw)
		}
	}
	for _, raw := range []string{"https://www.example.com/api/page", "https://api.example.com/v1/items"} {
		if found := related(t, sess, urlEntity(t, sess, raw), "discloses"); len(found) != 0 {
			t.Errorf("%s discloses %d things", raw, len(found))
		}
		if r := responses(t, sess, urlEntity(t, sess, raw)); len(r) != 1 || r[0].StatusCode != http.StatusOK {
			t.Errorf("%s: answers = %+v", raw, r)
		}
	}

	// no more are asked than the limit
	few := NewRecorder(e, "Renderer", &et.Source{Name: "Renderer", Confidence: 90}, "www.example.com")
	few.s.p.rules.MaxCallReads = 1
	few.Page(ctx, Rendered{URL: "https://www.example.com/more", Title: "More", Status: http.StatusOK,
		Calls: []string{"/api/config?v=9", "https://api.example.com/v1/items?page=2"}})
	before := asked["www.example.com/api/config?v=9"] + asked["api.example.com/v1/items?page=2"]
	mu.Unlock()
	few.ReadCalls(ctx)
	mu.Lock()
	if n := asked["www.example.com/api/config?v=9"] + asked["api.example.com/v1/items?page=2"] - before; n != 1 {
		t.Errorf("%d calls asked with a limit of 1", n)
	}
}
