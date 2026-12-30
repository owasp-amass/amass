// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"context"
	"io"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/amass/v6/internal/semantics"
	oamgen "github.com/owasp-amass/open-asset-model/general"
)

// A host whose home page is a site already crawled in the session (a
// catch-all virtual host) is read no further, and its home page names the
// first host's.
func TestCrawlerSkipsACatchAllHost(t *testing.T) {
	c := newTestCrawler(t)
	c.rules.MaxFollowedHosts = 0
	sess, d, e := webEvent(t)
	for _, host := range []string{"www.example.com", "alias.example.com"} {
		sess.Web().Handle("GET "+host+"/{$}", func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(rw, `<title>Admissions</title><a href="https://`+host+`/apply">Apply</a>`)
		})
		sess.Web().Handle("GET "+host+"/apply", func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(rw, `<title>Apply</title>`)
		})
	}
	if err := c.check(e); err != nil {
		t.Fatal(err)
	}

	alias := support.ServiceWithIdentifier("alias.example.com", "tcp", 443)
	alias.Type = "web-service"
	if err := c.check(&et.Event{Entity: sess.Asset(t, alias), Session: sess, Dispatcher: d}); err != nil {
		t.Fatal(err)
	}
	reqs := sess.Web().Requests()
	if !slices.Contains(reqs, "GET www.example.com/apply") || !slices.Contains(reqs, "GET alias.example.com/") ||
		slices.Contains(reqs, "GET alias.example.com/apply") {
		t.Errorf("requests = %v", reqs)
	}
	tags, _ := sess.DB().FindEntityTags(context.Background(), urlEntity(t, sess, "https://alias.example.com/"),
		time.Time{}, semantics.SameSiteProperty)
	if len(tags) != 1 || tags[0].Property.(*oamgen.SimpleProperty).PropertyValue != "https://www.example.com/" {
		t.Errorf("same_site_as tags = %v", tags)
	}
}

// A site that answers the same way, but with the values that change on every
// answer (dates, ETags, cookie values, CSP nonces), keeps one stored response
// per URL however often it is crawled.
func TestCrawlerKeepsOneResponseForAnUnchangedSite(t *testing.T) {
	c := newTestCrawler(t)
	c.rules.MaxFollowedHosts = 0
	sess, _, e := webEvent(t)
	n := 0
	sess.Web().Handle("GET www.example.com/{$}", func(rw http.ResponseWriter, _ *http.Request) {
		n++
		v := strconv.Itoa(n)
		rw.Header().Set("Content-Type", "text/html")
		rw.Header().Set("Date", "Mon, 30 Nov 2026 22:00:0"+v+" GMT")
		rw.Header().Set("ETag", `"`+v+`"`)
		rw.Header().Set("Set-Cookie", "sid=s"+v+"; Path=/; Secure; HttpOnly")
		rw.Header().Set("Content-Security-Policy", "script-src 'nonce-n"+v+"'")
		rw.Header().Set("Server", "nginx")
		_, _ = io.WriteString(rw, `<title>Home</title><a href="/about">About</a>`)
	})
	sess.Web().Handle("GET www.example.com/about", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/html")
		rw.Header().Set("Date", "Mon, 30 Nov 2026 22:00:0"+strconv.Itoa(n)+" GMT")
		_, _ = io.WriteString(rw, `<title>About</title>`)
	})

	// each crawl reads every URL again: nothing was read since now
	for i := 0; i < 3; i++ {
		if !c.crawl(e, "www.example.com", time.Now(), false).answered {
			t.Fatal("the site did not answer")
		}
	}
	if n != 3 {
		t.Fatalf("the home page was fetched %d times, want 3", n)
	}
	for _, raw := range []string{"https://www.example.com/", "https://www.example.com/about",
		"https://www.example.com/robots.txt"} {
		if got := responses(t, sess, urlEntity(t, sess, raw)); len(got) != 1 {
			t.Errorf("%s: %d stored responses, want 1: %+v", raw, len(got), got)
		}
	}
}

// A catch-all host whose home page redirects to the site's page is caught at
// that page.
func TestCrawlerSkipsACatchAllHostBehindARedirect(t *testing.T) {
	c := newTestCrawler(t)
	c.rules.MaxFollowedHosts = 0
	sess, d, e := webEvent(t)
	for _, host := range []string{"www.example.com", "alias.example.com"} {
		sess.Web().Handle("GET "+host+"/{$}", func(rw http.ResponseWriter, r *http.Request) {
			http.Redirect(rw, r, "/welcome", http.StatusFound)
		})
		sess.Web().Handle("GET "+host+"/welcome", func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(rw, `<title>Welcome</title><a href="/apply">Apply</a>`)
		})
		sess.Web().Handle("GET "+host+"/apply", func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(rw, `<title>Apply</title>`)
		})
	}
	if err := c.check(e); err != nil {
		t.Fatal(err)
	}
	alias := support.ServiceWithIdentifier("alias.example.com", "tcp", 443)
	alias.Type = "web-service"
	if err := c.check(&et.Event{Entity: sess.Asset(t, alias), Session: sess, Dispatcher: d}); err != nil {
		t.Fatal(err)
	}
	reqs := sess.Web().Requests()
	if !slices.Contains(reqs, "GET alias.example.com/welcome") || slices.Contains(reqs, "GET alias.example.com/apply") {
		t.Errorf("requests = %v", reqs)
	}
	tags, _ := sess.DB().FindEntityTags(context.Background(), urlEntity(t, sess, "https://alias.example.com/"),
		time.Time{}, semantics.SameSiteProperty)
	if len(tags) != 1 {
		t.Errorf("same_site_as tags = %v", tags)
	}
}

// A host whose home page was found to repeat another host's site is not
// walked again while that observation is within the TTL.
func TestCrawlerSkipsAKnownCatchAllHost(t *testing.T) {
	c := newTestCrawler(t)
	sess, _, e := webEvent(t)
	site(sess, http.StatusOK)
	home := urlEntity(t, sess, "https://www.example.com/")
	if _, err := sess.DB().CreateEntityProperty(context.Background(), home, &oamgen.SimpleProperty{
		PropertyName: semantics.SameSiteProperty, PropertyValue: "https://alias.example.com/"}); err != nil {
		t.Fatal(err)
	}
	if !c.crawl(e, "www.example.com", time.Now().Add(-time.Hour), false).answered {
		t.Fatal("a known catch-all host was not reported as answered")
	}
	if reqs := sess.Web().Requests(); len(reqs) != 0 {
		t.Errorf("requests = %v", reqs)
	}
}
