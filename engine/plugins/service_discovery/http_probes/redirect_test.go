// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package http_probes

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

func TestRedirectLocation(t *testing.T) {
	answer := func(status int, loc string) *amasshttp.Response {
		return &amasshttp.Response{StatusCode: status, Header: amasshttp.Header{"Location": {loc}}}
	}
	for _, tc := range []struct {
		resp *amasshttp.Response
		want string
	}{
		{answer(http.StatusMovedPermanently, "https://www.example.com/"), "https://www.example.com/"},
		{answer(http.StatusFound, "/login?next=%2F"), "http://example.com:8080/login?next=%2F"},
		{answer(http.StatusPermanentRedirect, "//cdn.example.net/x"), "http://cdn.example.net/x"},
		{answer(http.StatusOK, "https://www.example.com/"), ""},
		{answer(http.StatusFound, "ftp://files.example.com/"), ""},
		{answer(http.StatusFound, ""), ""},
	} {
		if got := redirectLocation("http://example.com:8080/", tc.resp); got != tc.want {
			t.Errorf("%d %v = %q, want %q", tc.resp.StatusCode, tc.resp.Header, got, tc.want)
		}
	}
}

// A redirect is stored as the service answered it: the redirect target is
// linked, the target host is dispatched when in scope, and the page it leads
// to is neither fetched nor fingerprinted on this service.
func TestProbeStoresTheRedirect(t *testing.T) {
	hp, sess := newProbing(t)
	sess.Scope().AddDomain("example.com")

	var followed atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			followed.Add(1)
		}
		http.Redirect(w, r, "https://www.example.com/home", http.StatusMovedPermanently)
	}))
	t.Cleanup(srv.Close)

	host := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	d := &plugintest.Dispatcher{}
	findings := hp.query(&et.Event{Entity: host, Session: sess, Dispatcher: d}, host, srv.URL, 80)
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want the service", len(findings))
	}
	svc := findings[0].To

	edges, err := sess.DB().OutgoingEdges(sess.Ctx(), svc, time.Time{}, "redirects_to")
	if err != nil || len(edges) != 1 {
		t.Fatalf("redirects_to edges = %v, %v", edges, err)
	}
	target, err := sess.DB().FindEntityById(sess.Ctx(), edges[0].ToEntity.ID)
	if err != nil {
		t.Fatal(err)
	}
	if u, ok := target.Asset.(*oamurl.URL); !ok || u.Raw != "https://www.example.com/home" {
		t.Errorf("the redirect target is %+v", target.Asset)
	}
	// the database answers zero edges with an error
	if fps, _ := sess.DB().OutgoingEdges(sess.Ctx(), svc, time.Time{}, "fingerprint"); len(fps) != 0 {
		t.Errorf("a redirect answer was fingerprinted: %d fingerprints", len(fps))
	}
	if n := followed.Load(); n != 0 {
		t.Errorf("%d requests went beyond the redirect (favicon or the target)", n)
	}
	if got := d.Names(); len(got) != 1 || got[0] != "www.example.com" {
		t.Errorf("dispatched = %v", got)
	}
}

// A redirect within the same origin is followed, so the page it leads to is
// the service's own and is fingerprinted; a later redirect to another site is
// stored, resolved against the last page asked for.
func TestProbeFollowsSameOriginRedirects(t *testing.T) {
	hp, sess := newProbing(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/console", http.StatusFound)
		case "/console":
			_, _ = w.Write([]byte(page))
		case "/away":
			http.Redirect(w, r, "/away/next", http.StatusFound)
		case "/away/next":
			w.Header().Set("Location", "https://www.example.net/")
			w.WriteHeader(http.StatusMovedPermanently)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	host := sess.Asset(t, &oamdns.FQDN{Name: "www.example.com"})
	e := &et.Event{Entity: host, Session: sess, Dispatcher: &plugintest.Dispatcher{}}
	findings := hp.query(e, host, srv.URL, 8080)
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want the service", len(findings))
	}
	if edges, _ := sess.DB().OutgoingEdges(sess.Ctx(), findings[0].To, time.Time{}, "redirects_to"); len(edges) != 0 {
		t.Errorf("a same-origin redirect was stored as leaving: %v", edges)
	}
	if fps := fingerprints(t, sess, findings[0].To); fps[fingerprint.Title] != "Example Portal" {
		t.Errorf("the page behind the redirect was not fingerprinted: %v", fps)
	}

	client, last := sameOriginClient(sess.Clients().Probe, srv.URL+"/away")
	resp, err := amasshttp.RequestWebPage(sess.Ctx(), client, &amasshttp.Request{URL: srv.URL + "/away"})
	if err != nil {
		t.Fatal(err)
	}
	if last() != srv.URL+"/away/next" || redirectLocation(last(), resp) != "https://www.example.net/" {
		t.Errorf("last request %q, redirect %q", last(), redirectLocation(last(), resp))
	}
}

func TestOriginOf(t *testing.T) {
	for raw, want := range map[string]string{
		"https://WWW.example.com/x": "https://www.example.com:443",
		"http://example.com:8080/":  "http://example.com:8080",
		"http://example.com/":       "http://example.com:80",
	} {
		u, err := url.Parse(raw)
		if err != nil || originOf(u) != want {
			t.Errorf("originOf(%q) = %q, want %q", raw, originOf(u), want)
		}
	}
}
