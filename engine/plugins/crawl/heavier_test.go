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
	"sync/atomic"
	"testing"
	"time"

	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/amass/v6/internal/semantics"
)

// fakeHeavier is a heavier crawler for the tests: ready or not, taking
// sites or not, keeping what it was given and how to give it back.
type fakeHeavier struct {
	ready bool
	takes bool
	taken []string
	back  func(why string)
}

func (h *fakeHeavier) Ready(*et.Event) bool { return h.ready }

func (h *fakeHeavier) Take(_ *et.Event, host string, back func(why string)) bool {
	if !h.takes {
		return false
	}
	h.taken, h.back = append(h.taken, host), back
	return true
}

func withHeavier(t *testing.T, h *fakeHeavier) {
	t.Helper()
	SetHeavier(h)
	t.Cleanup(func() { SetHeavier(nil) })
}

func sortedRequests(reqs []string) []string {
	out := append([]string(nil), reqs...)
	sort.Strings(out)
	return out
}

// With a heavier crawler ready, the built-in crawler reads the home page
// alone, storing its answer and its login form as ever, and hands the rest
// of the site over.
func TestCrawlerReadsOnlyTheHomePageOfASiteHandedOver(t *testing.T) {
	c := newTestCrawler(t)
	sess, _, e := webEvent(t)
	site(sess, http.StatusOK)
	h := &fakeHeavier{ready: true, takes: true}
	withHeavier(t, h)

	if err := c.check(e); err != nil {
		t.Fatal(err)
	}
	want := []string{"GET www.example.com/", "GET www.example.com/robots.txt"}
	if got := sortedRequests(sess.Web().Requests()); !slices.Equal(got, want) {
		t.Fatalf("requests = %v, want %v", got, want)
	}
	if !slices.Equal(h.taken, []string{"www.example.com"}) {
		t.Fatalf("handed over = %v", h.taken)
	}
	home := urlEntity(t, sess, "https://www.example.com/")
	if r := responses(t, sess, home); len(r) != 1 || r[0].StatusCode != 200 {
		t.Errorf("the home page's answer = %v", r)
	}
	tags, _ := sess.DB().FindEntityTags(context.Background(), home, time.Time{}, semantics.LoginFormProperty)
	if len(tags) != 1 {
		t.Errorf("login form tags = %v", tags)
	}

	// given back, the site is crawled here: the home page is walked through
	// what is stored, not fetched again, and robots.txt is read once a session
	h.back("its crawl did not finish")
	want = []string{"GET www.example.com/", "GET www.example.com/about", "GET www.example.com/about/",
		"GET www.example.com/robots.txt"}
	if got := sortedRequests(sess.Web().Requests()); !slices.Equal(got, want) {
		t.Errorf("requests after the site was given back = %v, want %v", got, want)
	}
}

// A site the heavier crawler does not take is crawled at once, and one
// that is not ready changes nothing.
func TestCrawlerCrawlsWhatTheHeavierCrawlerDoesNotTake(t *testing.T) {
	want := []string{"GET www.example.com/", "GET www.example.com/about", "GET www.example.com/about/",
		"GET www.example.com/robots.txt"}
	for name, h := range map[string]*fakeHeavier{"not ready": {}, "does not take it": {ready: true}} {
		c := newTestCrawler(t)
		sess, _, e := webEvent(t)
		site(sess, http.StatusOK)
		withHeavier(t, h)
		if err := c.check(e); err != nil {
			t.Fatal(err)
		}
		// the home page read first is walked by the crawl that follows
		if got := sortedRequests(sess.Web().Requests()); !slices.Equal(got, want) {
			t.Errorf("%s: requests = %v, want %v", name, got, want)
		}
		if len(h.taken) != 0 {
			t.Errorf("%s: handed over %v", name, h.taken)
		}
	}
}

// A site whose home page answers an error is handed over when a browser may
// be answered otherwise (a site that turns other clients away), and not when
// the page is not there. A site whose robots.txt cannot be read is not handed
// over: nothing of it may be crawled, and the CROWler would crawl it.
func TestCrawlerHandsOverASiteByItsHomePagesAnswer(t *testing.T) {
	for _, tc := range []struct {
		robots, home int
		handed       bool
	}{
		{http.StatusNotFound, http.StatusForbidden, true}, {http.StatusNotFound, http.StatusServiceUnavailable, true},
		{http.StatusNotFound, http.StatusNotFound, false}, {http.StatusNotFound, http.StatusGone, false},
		{http.StatusServiceUnavailable, http.StatusOK, false},
	} {
		c := newTestCrawler(t)
		sess, _, e := webEvent(t)
		w := sess.Web()
		w.Reply("GET www.example.com/robots.txt", tc.robots, "")
		w.Reply("GET www.example.com/{$}", tc.home, "")
		h := &fakeHeavier{ready: true, takes: true}
		withHeavier(t, h)
		if err := c.check(e); err != nil {
			t.Fatal(err)
		}
		if got := len(h.taken) == 1; got != tc.handed {
			t.Errorf("robots.txt answers %d, the home page %d: handed over = %v, want %v", tc.robots, tc.home, got,
				tc.handed)
		}
	}
}

// A host that repeats another host's site, or whose home page leads to
// another origin, is not handed to the heavier crawler.
func TestCrawlerHandsOverOnlyASiteOfItsOwn(t *testing.T) {
	c := newTestCrawler(t)
	sess, _, e := webEvent(t)
	w := sess.Web()
	w.Reply("GET www.example.com/robots.txt", http.StatusNotFound, "")
	w.Handle("GET www.example.com/{$}", func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, "https://portal.example.org/", http.StatusFound)
	})
	h := &fakeHeavier{ready: true, takes: true}
	withHeavier(t, h)
	if err := c.check(e); err != nil {
		t.Fatal(err)
	}
	if len(h.taken) != 0 {
		t.Errorf("a home page that redirects to another origin was handed over: %v", h.taken)
	}
}

// The built-in crawler asks the scripts its pages load too: those of hosts
// in scope, once, and what one discloses is stored on it.
func TestCrawlerReadsTheScriptsOfItsPages(t *testing.T) {
	c := newTestCrawler(t)
	c.rules.MaxFollowedHosts = 0
	sess, _, e := webEvent(t)
	var asked atomic.Int32
	sess.Web().Handle("GET www.example.com/{$}", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(rw, `<title>Home</title><script src="/app.js"></script>`+
			`<script src="https://cdn.example.net/lib.js"></script>`)
	})
	sess.Web().Handle("GET www.example.com/app.js", func(rw http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		rw.Header().Set("Content-Type", "text/javascript")
		_, _ = io.WriteString(rw, `var upload = "https://files.example.com/a.bin?X-Amz-Credential=`+
			`ASIAY34FZKBOKMUTVV7A%2F20261128%2Fus-east-1";`)
	})

	if !c.crawl(e, "www.example.com", time.Now(), false).answered {
		t.Fatal("the site did not answer")
	}
	if n := asked.Load(); n != 1 {
		t.Errorf("the site's script was asked %d times, want 1", n)
	}
	script := urlEntity(t, sess, "https://www.example.com/app.js")
	if found := related(t, sess, script, "discloses"); len(found) == 0 {
		t.Error("what the script discloses was not stored on it")
	}
	if r := responses(t, sess, script); len(r) != 1 || r[0].StatusCode != http.StatusOK {
		t.Errorf("the script's answers = %+v", r)
	}
}
