// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"golang.org/x/time/rate"
)

// urlscanScan is one scan of a search answer: the page it loaded, the host
// it was asked to load, and its sort value.
func urlscanScan(page, task, sort string) string {
	return `{"task": {"domain": "` + task + `", "visibility": "public"}, "page": {"domain": "` + page +
		`", "ip": "192.0.2.10", "asn": "AS64500"}, "_id": "x", "sort": [` + sort + `]}`
}

func urlscanAnswer(scans ...string) string {
	return `{"results": [` + strings.Join(scans, ",") + `], "total": ` + "7" +
		`, "took": 3, "has_more": false, "search_date_limit_days": 30}`
}

// urlscanServer answers each search with the next of the given answers and
// keeps the queries it was asked.
type urlscanServer struct {
	mu      sync.Mutex
	asked   []string
	answers []func(w http.ResponseWriter)
}

func (s *urlscanServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	n := len(s.asked)
	s.asked = append(s.asked, r.URL.Query().Get("q")+" size="+r.URL.Query().Get("size")+
		" after="+r.URL.Query().Get("search_after"))
	s.mu.Unlock()
	if n >= len(s.answers) {
		http.Error(w, "nothing more was expected", http.StatusInternalServerError)
		return
	}
	s.answers[n](w)
}

func (s *urlscanServer) queries() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.asked...)
}

func urlscanBody(body string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.Header().Set("X-Rate-Limit-Remaining", "25")
		_, _ = io.WriteString(w, body)
	}
}

// newURLScan returns the plugin asking a test server, two scans a page.
func newURLScan(t *testing.T, answers ...func(http.ResponseWriter)) (*urlscan, *urlscanServer) {
	t.Helper()
	server := &urlscanServer{answers: answers}
	srv := httptest.NewServer(server)
	t.Cleanup(srv.Close)

	u := NewURLScan().(*urlscan)
	u.rlimit = rate.NewLimiter(rate.Inf, 1)
	u.catalog.SearchAPI = srv.URL + "/api/v1/search"
	u.catalog.PageSize = 2
	return u, server
}

func TestParseURLScan(t *testing.T) {
	page, err := parseURLScan([]byte(urlscanAnswer(
		urlscanScan("WWW.Example.com.", "example.com", `1797770455273, "01a29377-f873"`),
		urlscanScan("", "dev.example.com", `1797770455001, "01a29377-aaaa"`))))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"www.example.com", "example.com", "", "dev.example.com"}; !slices.Equal(page.hosts, want) {
		t.Errorf("hosts = %q, want %q", page.hosts, want)
	}
	// the next page is asked for by the last scan's sort value, as it stands
	if page.after != "1797770455001,01a29377-aaaa" || page.days != 30 {
		t.Errorf("after %q, days %d", page.after, page.days)
	}

	// no scans is an answer; no results list is not one
	if page, err := parseURLScan([]byte(`{"results": [], "total": 0}`)); err != nil || len(page.hosts) != 0 {
		t.Errorf("an empty answer: %v, %v", page.hosts, err)
	}
	for _, bad := range []string{`{"message": "Rate limit exceeded", "status": 429}`, `<html>busy</html>`, ``} {
		if _, err := parseURLScan([]byte(bad)); err == nil {
			t.Errorf("%q was read as an answer", bad)
		}
	}
}

// A search reads a page after another by the last scan's sort value, keeps
// the names in scope that the scans loaded or were asked to load, each once,
// and stops when a page is not full.
func TestURLScanSearchPages(t *testing.T) {
	u, server := newURLScan(t,
		urlscanBody(urlscanAnswer(
			urlscanScan("www.example.com", "example.com", `1797770455273, "aaa"`),
			urlscanScan("shop.example.com", "login.example.org", `1797770455100, "bbb"`))),
		urlscanBody(urlscanAnswer(urlscanScan("dev.example.com", "www.example.com", `1797770455001, "ccc"`))))

	names, answered := u.search(&et.Event{Session: apiSession(t)}, "example.com")
	if want := []string{"www.example.com", "example.com", "shop.example.com", "dev.example.com"}; !answered ||
		!slices.Equal(names, want) {
		t.Errorf("names = %v (answered %v), want %v", names, answered, want)
	}
	const q = "page.domain:example.com OR task.domain:example.com size=2 after="
	if got := server.queries(); !slices.Equal(got, []string{q, q + "1797770455100,bbb"}) {
		t.Errorf("asked %q", got)
	}
}

// No more than max_pages pages are read, however many scans there are.
func TestURLScanSearchIsBounded(t *testing.T) {
	full := urlscanBody(urlscanAnswer(urlscanScan("www.example.com", "example.com", `1, "a"`),
		urlscanScan("www.example.com", "example.com", `1, "a"`)))
	u, server := newURLScan(t, full, full, full, full)
	u.catalog.MaxPages = 3

	if names, answered := u.search(&et.Event{Session: apiSession(t)}, "example.com"); !answered || len(names) != 2 {
		t.Errorf("names = %v, answered %v", names, answered)
	}
	if got := len(server.queries()); got != 3 {
		t.Errorf("asked %d times, want 3", got)
	}
}

// When the service says the quota is used up, with a 429 or with none left
// on an answer, nothing more is asked until it is renewed; what an answer
// held is kept, and a domain it gave no answer for counts as not asked.
func TestURLScanKeepsToTheQuota(t *testing.T) {
	refused := func(w http.ResponseWriter) {
		w.Header().Set("X-Rate-Limit-Reset-After", "120")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"message": "Rate limit exceeded", "status": 429}`)
	}
	u, server := newURLScan(t, refused)
	e := &et.Event{Session: apiSession(t)}
	if names, answered := u.search(e, "example.com"); answered || len(names) != 0 {
		t.Errorf("a refused search gave %v, answered %v", names, answered)
	}
	if wait := u.quietFor(); wait < 100*time.Second || wait > 120*time.Second {
		t.Errorf("quiet for %v, want the two minutes the service named", wait)
	}
	// asked about another domain meanwhile, it sends nothing
	if _, answered := u.search(e, "example.com"); answered || len(server.queries()) != 1 {
		t.Errorf("asked %d times while the quota was used up", len(server.queries()))
	}

	// the last request the quota allowed: its scans are kept, no page follows
	last := func(w http.ResponseWriter) {
		w.Header().Set("X-Rate-Limit-Remaining", "0")
		w.Header().Set("X-Rate-Limit-Reset-After", "999999")
		_, _ = io.WriteString(w, urlscanAnswer(urlscanScan("www.example.com", "example.com", `2, "a"`),
			urlscanScan("dev.example.com", "example.com", `1, "b"`)))
	}
	u, server = newURLScan(t, last)
	names, answered := u.search(e, "example.com")
	if !answered || len(names) != 3 || len(server.queries()) != 1 {
		t.Errorf("names %v, answered %v, asked %d times", names, answered, len(server.queries()))
	}
	// a wait the service names is never taken for longer than the catalog allows
	if wait, most := u.quietFor(), time.Duration(u.catalog.MaxQuietSeconds)*time.Second; wait <= 0 || wait > most {
		t.Errorf("quiet for %v, want at most %v", wait, most)
	}
}

// An answer that is not one stores nothing and counts as not asked.
func TestURLScanUnreadAnswer(t *testing.T) {
	u, _ := newURLScan(t, urlscanBody(`<html>Service Unavailable</html>`))
	if names, answered := u.search(&et.Event{Session: apiSession(t)}, "example.com"); answered || len(names) != 0 {
		t.Errorf("names %v, answered %v", names, answered)
	}
}

// Only a registered domain in scope is asked about, once within the TTL,
// and the names found are stored with urlscan.io as their source.
func TestURLScanCheck(t *testing.T) {
	u, server := newURLScan(t, urlscanBody(urlscanAnswer(urlscanScan("www.example.com", "example.com", `1, "a"`))))
	sess := apiSession(t)
	d := &plugintest.Dispatcher{}
	event := func(name string, sld bool) *et.Event {
		return &et.Event{Name: name, Entity: sess.Asset(t, &oamdns.FQDN{Name: name}), Session: sess, Dispatcher: d,
			Meta: &support.FQDNMeta{SLDInScope: sld}}
	}

	// a name under the domain is not asked about: its domain is
	if err := u.check(event("www.example.com", false)); err != nil || len(server.queries()) != 0 {
		t.Fatalf("a name that is no registered domain was asked about: %v, %v", server.queries(), err)
	}
	e := event("example.com", true)
	for range 2 {
		if err := u.check(e); err != nil {
			t.Fatal(err)
		}
	}
	if got := len(server.queries()); got != 1 {
		t.Errorf("asked %d times, want once within the TTL", got)
	}
	found, err := sess.DB().FindEntitiesByContent(context.Background(), oam.FQDN, time.Time{}, 1,
		dbt.ContentFilters{"name": "www.example.com"})
	if err != nil || len(found) != 1 {
		t.Fatalf("www.example.com is stored %d times: %v", len(found), err)
	}
	if !support.AssetMonitoredWithinTTL(sess, e.Entity, u.source, time.Now().Add(-time.Minute)) {
		t.Error("the domain was not marked as asked about")
	}
}

// The catalog's query is sent as urlscan.io's documentation writes it.
func TestURLScanCatalog(t *testing.T) {
	c := semantics.URLScanCatalog()
	got := c.SearchURL("example.com", "")
	if !strings.HasPrefix(got, "https://urlscan.io/api/v1/search?") ||
		!strings.Contains(got, "q=page.domain%3Aexample.com+OR+task.domain%3Aexample.com") ||
		!strings.Contains(got, "size=100") || strings.Contains(got, "search_after") {
		t.Errorf("the first page is asked for at %s", got)
	}
	if got := c.SearchURL("example.com", `1797770455100,bbb`); !strings.Contains(got, "search_after=1797770455100%2Cbbb") {
		t.Errorf("the next page is asked for at %s", got)
	}
	if len(c.Sources) == 0 || c.RequestSeconds <= 0 || c.MaxPages <= 0 {
		t.Errorf("the catalog is incomplete: %+v", c)
	}
}
