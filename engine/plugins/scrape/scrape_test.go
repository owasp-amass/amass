// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scrape

import (
	"bytes"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	"golang.org/x/time/rate"
)

// site serves the pages a test gives, by path, counting the requests; any
// other path is a 404.
func site(t *testing.T, pages map[string]func(w http.ResponseWriter)) (*httptest.Server, *atomic.Int32) {
	t.Helper()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if page, ok := pages[r.URL.Path]; ok {
			page(w)
			return
		}

		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	return srv, &hits
}

func body(s string) func(w http.ResponseWriter) {
	return func(w http.ResponseWriter) { _, _ = fmt.Fprint(w, s) }
}

func status(code int) func(w http.ResponseWriter) {
	return func(w http.ResponseWriter) { http.Error(w, "slow down: a.example.com", code) }
}

func session(t *testing.T) (*plugintest.Session, *plugintest.Dispatcher) {
	t.Helper()

	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Scope().AddDomain("example.com")
	return sess, &plugintest.Dispatcher{}
}

var unlimited = rate.NewLimiter(rate.Inf, 1)

// Only the in-scope names are kept, and paging stops at the first page that
// adds no new name.
func TestScrapePagesStopsWhenNothingIsNew(t *testing.T) {
	sess, _ := session(t)
	srv, hits := site(t, map[string]func(http.ResponseWriter){
		"/1": body("www.example.com mail.example.com other.org"),
		"/2": body("dev.example.com www.example.com"),
		"/3": body("www.example.com dev.example.com"),
		"/4": body("late.example.com"),
	})

	got := scrapePages(&et.Event{Session: sess}, unlimited, 10, nil, func(i int) string {
		return fmt.Sprintf("%s/%d", srv.URL, i)
	})
	slices.Sort(got)
	if strings.Join(got, ",") != "dev.example.com,mail.example.com,www.example.com" {
		t.Errorf("got %v", got)
	}
	if hits.Load() != 3 {
		t.Errorf("%d pages were requested, want 3: the third added nothing", hits.Load())
	}
}

// A site that rate limits or fails is not asked for more pages, and its
// error page is not read for names.
func TestScrapePagesStopsOnRefusal(t *testing.T) {
	for _, code := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusForbidden} {
		sess, _ := session(t)
		srv, hits := site(t, map[string]func(http.ResponseWriter){
			"/1": body("www.example.com"),
			"/2": status(code),
			"/3": body("dev.example.com"),
		})

		got := scrapePages(&et.Event{Session: sess}, unlimited, 10, nil, func(i int) string {
			return fmt.Sprintf("%s/%d", srv.URL, i)
		})
		if strings.Join(got, ",") != "www.example.com" || hits.Load() != 2 {
			t.Errorf("status %d: got %v after %d requests, want www.example.com after 2", code, got, hits.Load())
		}
	}
}

// The page limit is kept even when every page has new names.
func TestScrapePagesKeepsThePageLimit(t *testing.T) {
	sess, _ := session(t)
	pages := map[string]func(http.ResponseWriter){}
	for i := 1; i <= 10; i++ {
		pages[fmt.Sprintf("/%d", i)] = body(fmt.Sprintf("n%d.example.com", i))
	}

	srv, hits := site(t, pages)

	_ = scrapePages(&et.Event{Session: sess}, unlimited, 3, nil, func(i int) string {
		return fmt.Sprintf("%s/%d", srv.URL, i)
	})
	if hits.Load() != 3 {
		t.Errorf("%d pages were requested, want 3", hits.Load())
	}
}

// A scraping plugin stores and dispatches the in-scope names it finds, and
// does not ask again for the same name within the TTL.
func TestScraperFindsNamesOncePerTTL(t *testing.T) {
	srv, hits := site(t, map[string]func(http.ResponseWriter){
		"/example.com": body("<a href='https://api.example.com/'>api.example.com</a> cdn.other.net"),
	})

	sess, disp := session(t)
	rd := NewRapidDNS().(*search)
	rd.rlimit = unlimited
	rd.fmtstr = srv.URL + "/%s"

	name := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	e := &et.Event{Name: "example.com", Entity: name, Session: sess, Dispatcher: disp,
		Meta: &support.FQDNMeta{SLDInScope: true}}
	if err := rd.check(e); err != nil {
		t.Fatal(err)
	}
	if got := disp.Names(); !slices.Equal(got, []string{"api.example.com"}) {
		t.Errorf("dispatched %v, want api.example.com", got)
	}

	if err := rd.check(e); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Errorf("the site was asked %d times, want once within the TTL", hits.Load())
	}
}

// Names outside the scope's registered domains are not looked up at all.
func TestScraperSkipsNamesOutOfScope(t *testing.T) {
	srv, hits := site(t, nil)

	sess, disp := session(t)
	d := NewDuckDuckGo().(*search)
	d.rlimit = unlimited
	d.fmtstr = srv.URL + "/%s/%s"

	name := sess.Asset(t, &oamdns.FQDN{Name: "other.org"})
	if err := d.check(&et.Event{Name: "other.org", Entity: name, Session: sess, Dispatcher: disp,
		Meta: &support.FQDNMeta{SLDInScope: false}}); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 0 {
		t.Errorf("the site was asked %d times for a name out of scope", hits.Load())
	}
}

// IPverse adds an autonomous system's announced netblocks once within the
// TTL, and asks again later when the site refused.
func TestIPVerseNetblocks(t *testing.T) {
	refuse := atomic.Bool{}
	refuse.Store(true)
	srv, hits := site(t, map[string]func(http.ResponseWriter){
		"/64496": func(w http.ResponseWriter) {
			if refuse.Load() {
				status(http.StatusTooManyRequests)(w)
				return
			}

			body(`{"asn":64496,"subnets":{"ipv4":["192.0.2.0/24"],"ipv6":["2001:db8::/32"]}}`)(w)
		},
	})

	var buf bytes.Buffer
	sess, _ := session(t)
	v := NewIPVerse().(*ipverse)
	v.log = slog.New(slog.NewTextHandler(&buf, nil))
	v.rlimit = unlimited
	v.fmtstr = srv.URL + "/%d"
	as := sess.Asset(t, &oamnet.AutonomousSystem{Number: 64496})
	e := &et.Event{Name: "AS64496", Entity: as, Session: sess}

	if err := v.check(e); err != nil {
		t.Fatal(err)
	}
	if n, _ := sess.CIDRanger().ContainingNetworks(net.ParseIP("192.0.2.1")); len(n) != 0 {
		t.Error("a refused request added netblocks")
	}

	refuse.Store(false)
	for range 2 {
		if err := v.check(e); err != nil {
			t.Fatal(err)
		}
	}
	for _, ip := range []string{"192.0.2.1", "2001:db8::1"} {
		if n, _ := sess.CIDRanger().ContainingNetworks(net.ParseIP(ip)); len(n) != 1 {
			t.Errorf("%s is in %d netblocks, want 1", ip, len(n))
		}
	}
	if hits.Load() != 2 {
		t.Errorf("the site was asked %d times, want twice: once refused, then once within the TTL", hits.Load())
	}

	// the session's summary line counts both requests and what the answer held
	v.summary.FlushAll()
	if out := buf.String(); !strings.Contains(out, `msg="autonomous system prefixes fetched"`) ||
		!strings.Contains(out, "answered=1 not_served=1 netblocks=2") {
		t.Errorf("summary: %s", out)
	}
}

// A session's searches of a site are summed up in one line: how many gave
// names in scope, gave none or were not served, with the pages served and
// the names found.
func TestSearchSummary(t *testing.T) {
	srv, _ := site(t, map[string]func(http.ResponseWriter){
		"/names/1": body("api.example.com www.example.com other.org"),
		"/names/2": body("api.example.com"),
		"/quiet/1": body("nothing to see"),
	})

	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	sum := newSearchSummary(&log)

	sess, _ := session(t)
	for _, search := range []string{"names", "quiet", "refused"} {
		_ = scrapePages(&et.Event{Session: sess}, unlimited, 5, sum, func(i int) string {
			return fmt.Sprintf("%s/%s/%d", srv.URL, search, i)
		})
	}

	sum.FlushAll()
	if out := buf.String(); !strings.Contains(out, `msg="searches scraped"`) ||
		!strings.Contains(out, "with_names=1 no_names=1 not_served=1 pages=3 names=2") {
		t.Errorf("summary: %s", out)
	}
}

// The sites share one plugin type, and each keeps its own name, place among
// the handlers, number of pages, confidence, and order of the page number
// and the domain name in its addresses.
func TestSearchSites(t *testing.T) {
	for _, site := range []struct {
		plugin     func() et.Plugin
		name       string
		position   int
		pages      int
		confidence int
		fmtstr     string
		page       string
	}{
		{NewBing, "Bing", 33, 9, 60, "%d|%s|%s", "2|example.com|example.com"},
		{NewDNSHistory, "DNSHistory", 34, 19, 60, "%d|%s", "2|example.com"},
		{NewDuckDuckGo, "DuckDuckGo", 35, 1, 60, "%s|%s", "example.com|example.com"},
		{NewRapidDNS, "RapidDNS", 36, 1, 70, "%s", "example.com"},
		{NewSiteDossier, "SiteDossier", 37, 19, 60, "%s|%d", "example.com|2"},
	} {
		s := site.plugin().(*search)
		if s.Name() != site.name || s.source.Name != site.name || s.source.Confidence != site.confidence ||
			s.position != site.position || s.pages != site.pages {
			t.Errorf("%s: name %q, source %v, position %d, pages %d", site.name, s.Name(), s.source, s.position, s.pages)
		}
		if strings.Count(s.fmtstr, "%") != strings.Count(site.fmtstr, "%") {
			t.Errorf("%s: its address %q does not take what its plugin gives it", site.name, s.fmtstr)
		}
		if got := s.url(site.fmtstr, 2, "example.com"); got != site.page {
			t.Errorf("%s: page 2 for example.com = %q, want %q", site.name, got, site.page)
		}
	}
}
