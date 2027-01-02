// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package archive

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamurl "github.com/owasp-amass/open-asset-model/url"
	"golang.org/x/time/rate"
)

func newWayback(t *testing.T, code int, page string) (*wayback, *plugintest.Session, *plugintest.Dispatcher,
	*et.Event, *atomic.Int32) {
	t.Helper()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// the documents query finds none here (see TestWaybackDocumentsFirst)
		if r.URL.Query().Get("filter") != "" {
			w.WriteHeader(code)
			_, _ = fmt.Fprint(w, `[["original","timestamp"]]`)
			return
		}
		// archived homepages are counted apart from the index (see
		// wayback_analytics_test.go)
		if !strings.HasPrefix(r.URL.Path, "/web/") {
			hits.Add(1)
		}
		w.WriteHeader(code)
		_, _ = fmt.Fprint(w, page)
	}))
	t.Cleanup(srv.Close)

	sess := plugintest.NewSession(t)
	sess.TTL(60)
	nameListing(t, sess, "Wayback")
	sess.Scope().AddDomain("example.com")
	disp := &plugintest.Dispatcher{}

	w := NewWayback().(*wayback)
	w.rlimit = rate.NewLimiter(rate.Inf, 1)
	w.backoff = nil
	w.URL = srv.URL + "/cdx?url="
	w.SnapshotURL = srv.URL + "/web/"
	w.queue = inline{}

	name := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	return w, sess, disp, &et.Event{Name: "example.com", Entity: name, Session: sess, Dispatcher: disp,
		Meta: &support.FQDNMeta{SLDInScope: true}}, &hits
}

// dispatched splits the dispatched events into the names and the URLs.
func dispatched(d *plugintest.Dispatcher) (names, urls []string) {
	for _, e := range d.Events() {
		switch a := e.Entity.Asset.(type) {
		case *oamdns.FQDN:
			names = append(names, a.Name)
		case *oamurl.URL:
			urls = append(urls, a.Raw)
		}
	}

	slices.Sort(names)
	slices.Sort(urls)
	return names, urls
}

const archivePage = `[["original","timestamp"],
	["https://WWW.Example.com/index.html","20190304050607"],
	["http://www.example.com/login.php?next=/admin","20200101000000"],
	["https://www.example.com/img/logo.png","20200101000000"],
	["https://dev.example.com:8443/x","20210615120000"],
	["https://cdn.other.net/example.com","20200101000000"],
	["http://mailto:info@www.example.com/?subject=Hello","20200101000000"],
	["http://jane.doe@www.example.com/?trk=post","20200101000000"],
	["bad","row","extra"]]`

// The archived URLs' in-scope names are stored once each, in lowercase, and
// the domain is not asked about again within the TTL.
func TestWaybackNames(t *testing.T) {
	w, _, disp, e, hits := newWayback(t, http.StatusOK, archivePage)

	for range 2 {
		if err := w.check(e); err != nil {
			t.Fatal(err)
		}
	}

	names, _ := dispatched(disp)
	if !slices.Equal(names, []string{"dev.example.com", "www.example.com"}) {
		t.Errorf("dispatched names %v", names)
	}
	if hits.Load() != 1 {
		t.Errorf("the archive was asked %d times, want once within the TTL", hits.Load())
	}
}

// The in-scope URLs are kept, except static files and email addresses
// mangled into links (a user or password in the URL), with the date the
// archive first captured them; an out-of-scope host's URL is not kept.
func TestWaybackURLs(t *testing.T) {
	w, sess, disp, e, _ := newWayback(t, http.StatusOK, archivePage)
	if err := w.check(e); err != nil {
		t.Fatal(err)
	}

	_, urls := dispatched(disp)
	want := []string{
		"http://www.example.com/login.php?next=/admin",
		"https://dev.example.com:8443/x",
		"https://www.example.com/index.html",
	}
	if !slices.Equal(urls, want) {
		t.Fatalf("kept URLs %v, want %v", urls, want)
	}

	ctx := context.Background()
	ents, err := sess.DB().FindEntitiesByContent(ctx, oam.URL, time.Time{}, 0,
		dbt.ContentFilters{"url": "https://dev.example.com:8443/x"})
	if err != nil || len(ents) != 1 {
		t.Fatalf("stored URL lookup = %v, %v", ents, err)
	}
	tags, err := sess.DB().FindEntityTags(ctx, ents[0], time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	var first, source string
	for _, tag := range tags {
		switch p := tag.Property.(type) {
		case *oamgen.SimpleProperty:
			if p.PropertyName == PropArchiveFirstSeen {
				first = p.PropertyValue
			}
		case *oamgen.SourceProperty:
			source = p.DataSource
		}
	}
	if first != "2021-06-15T12:00:00Z" || source != "Wayback" {
		t.Errorf("archive_first_seen = %q, source = %q", first, source)
	}
}

// The archive is asked only when the policy names its transformation.
func TestWaybackIsOffUnlessNamed(t *testing.T) {
	w, sess, disp, e, hits := newWayback(t, http.StatusOK, archivePage)
	delete(sess.Config().Transformations, "FQDN->Wayback")

	if err := w.check(e); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 0 || len(disp.Events()) != 0 {
		t.Errorf("unnamed, the archive was asked %d times and %d events were dispatched", hits.Load(),
			len(disp.Events()))
	}
}

// A subdomain does not ask the archive again: the registered domain's
// domain-wide query already covers it.
func TestWaybackAsksOncePerDomain(t *testing.T) {
	w, sess, _, _, hits := newWayback(t, http.StatusOK, archivePage)

	sub := sess.Asset(t, &oamdns.FQDN{Name: "dev.example.com"})
	e := &et.Event{Name: "dev.example.com", Entity: sub, Session: sess, Dispatcher: &plugintest.Dispatcher{},
		Meta: &support.FQDNMeta{SLDInScope: true}}
	if err := w.check(e); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 0 {
		t.Errorf("a subdomain asked the archive %d times", hits.Load())
	}
}

// A rate limited or failed answer is not read for names or URLs, and does
// not count as asking: the domain is asked again on its next event.
func TestWaybackRefusal(t *testing.T) {
	w, _, disp, e, hits := newWayback(t, http.StatusTooManyRequests, `[["https://www.example.com/","20200101000000"]]`)

	for range 2 {
		if err := w.check(e); err != nil {
			t.Fatal(err)
		}
	}
	if got := disp.Events(); len(got) != 0 {
		t.Errorf("a refused answer dispatched %d events", len(got))
	}
	if hits.Load() != 2 {
		t.Errorf("asked %d times, want 2: a refusal is not an answer", hits.Load())
	}
}

// A request the archive refuses for load is asked again after the backoff,
// and the answer that follows is read.
func TestWaybackRetriesOverload(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("filter") != "" {
			_, _ = fmt.Fprint(w, `[["original","timestamp"]]`)
			return
		}
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = fmt.Fprint(w, archivePage)
	}))
	t.Cleanup(srv.Close)

	w, _, disp, e, _ := newWayback(t, http.StatusOK, archivePage)
	w.URL = srv.URL + "/cdx?url="
	w.backoff = []time.Duration{0}

	if err := w.check(e); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 2 {
		t.Errorf("asked %d times, want a retry after the 503", hits.Load())
	}
	if _, urls := dispatched(disp); len(urls) == 0 {
		t.Error("the answer after the retry was not read")
	}
}

// Over the cap, URLs with a query string win, then deeper paths.
func TestKeepURLsPrefersParametersAndDepth(t *testing.T) {
	mk := func(raw string) archivedURL { return archivedURL{url: support.RawURLToOAM(raw)} }
	urls := []archivedURL{
		mk("https://www.example.com/"),
		mk("https://www.example.com/a/b/c"),
		mk("https://www.example.com/search?q=x"),
		mk("https://www.example.com/a"),
	}

	got := keepURLs(urls, 2)
	if len(got) != 2 || got[0].url.Raw != "https://www.example.com/search?q=x" ||
		got[1].url.Raw != "https://www.example.com/a/b/c" {
		t.Errorf("kept %v", []string{got[0].url.Raw, got[1].url.Raw})
	}
	if got := keepURLs(urls[:1], 2); len(got) != 1 {
		t.Errorf("under the cap, all URLs are kept: %d", len(got))
	}
}

// A page that holds more captures ends with an empty row and the resume key;
// the key is not read as a capture.
func TestWaybackRowsResumeKey(t *testing.T) {
	raw := [][]string{
		{"original", "timestamp"},
		{"https://www.example.com/a", "20200101000000"},
		{"https://www.example.com/b", "20200102000000"},
		{},
		{"com,example)/b 20200102000000"},
	}

	rows, next := waybackRows(raw)
	if len(rows) != 3 || rows[2].raw != "https://www.example.com/b" {
		t.Errorf("rows = %v, want the header and two captures", rows)
	}
	if next != "com,example)/b 20200102000000" {
		t.Errorf("resume key = %q", next)
	}

	if _, next := waybackRows(raw[:3]); next != "" {
		t.Errorf("the last page has no resume key, got %q", next)
	}
}

// Over the cap, documents win first: the documents collector reads them, and
// a site with many parameterized pages must not crowd them out.
func TestKeepURLsPrefersDocuments(t *testing.T) {
	mk := func(raw string) archivedURL { return archivedURL{url: support.RawURLToOAM(raw)} }
	urls := []archivedURL{
		mk("https://www.example.com/?p=1"),
		mk("https://www.example.com/?p=2"),
		mk("https://www.example.com/files/Annual-Report.PDF"),
		mk("https://www.example.com/a/b/c"),
	}

	got := keepURLs(urls, 2)
	if len(got) != 2 || got[0].url.Raw != "https://www.example.com/files/Annual-Report.PDF" {
		t.Errorf("kept %v, want the document first", []string{got[0].url.Raw, got[1].url.Raw})
	}
}

// The documents query asks the CDX server for document captures only, and
// its answer is read like any page.
func TestWaybackDocumentsQuery(t *testing.T) {
	var filter string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		filter = r.URL.Query().Get("filter")
		_, _ = fmt.Fprint(w, `[["original","timestamp"],["https://www.example.com/a.pdf","20200101000000"]]`)
	}))
	t.Cleanup(srv.Close)

	w, _, _, e, _ := newWayback(t, http.StatusOK, archivePage)
	w.URL = srv.URL + "/cdx?url="
	rows, ok := w.documents(e.Session.Ctx(), e, "example.com")
	if !ok || len(rows) != 1 || rows[0].raw != "https://www.example.com/a.pdf" {
		t.Fatalf("rows %+v, answered %v", rows, ok)
	}
	if filter != "original:"+documentPattern() {
		t.Errorf("filter %q", filter)
	}

	re := regexp.MustCompile(documentPattern())
	for _, u := range []string{"https://x.example.com/a.pdf", "https://x.example.com/B.DOCX?dl=1",
		"http://x.example.com/deck.pptx"} {
		if !re.MatchString(u) {
			t.Errorf("pattern misses %s", u)
		}
	}
	for _, u := range []string{"https://x.example.com/?p=1", "https://x.example.com/pdf/index.html"} {
		if re.MatchString(u) {
			t.Errorf("pattern matches %s", u)
		}
	}
}

// The domain's documents are asked for and handed to the pipeline before its
// full listing is read, so the documents collector starts on them at once,
// and a document the listing also holds is handed over only once.
func TestWaybackDocumentsFirst(t *testing.T) {
	const doc = "https://www.example.com/a.pdf"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("filter") != "" {
			_, _ = fmt.Fprintf(w, `[["original","timestamp"],[%q,"20200101000000"]]`, doc)
			return
		}
		_, _ = fmt.Fprint(w, strings.Replace(archivePage, `["bad"`,
			fmt.Sprintf(`[%q,"20220101000000"],["bad"`, doc), 1))
	}))
	t.Cleanup(srv.Close)

	w, _, disp, e, _ := newWayback(t, http.StatusOK, archivePage)
	w.URL = srv.URL + "/cdx?url="
	if err := w.check(e); err != nil {
		t.Fatal(err)
	}

	var urls []string
	for _, ev := range disp.Events() {
		if u, ok := ev.Entity.Asset.(*oamurl.URL); ok {
			urls = append(urls, u.Raw)
		}
	}
	if len(urls) < 2 || urls[0] != doc {
		t.Fatalf("dispatched URLs %v, want the document first", urls)
	}
	if slices.Contains(urls[1:], doc) {
		t.Errorf("the document was handed over twice: %v", urls)
	}
}
