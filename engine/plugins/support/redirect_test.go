// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
)

func TestRedirectAllowed(t *testing.T) {
	inScope := func(host string) bool { return host == "example.com" || strings.HasSuffix(host, ".example.com") }

	for _, c := range []struct {
		first, next string
		want        bool
	}{
		{"https://example.com/a", "https://www.example.com/a", true},
		{"https://example.com/a", "https://WWW.Example.com/a", true},
		{"https://example.com/a", "http://www.example.com/a", true},
		{"https://example.com/a", "https://www.example.com:443/a", true},
		{"http://example.com/a", "http://www.example.com:80/a", true},
		{"https://example.com:8443/a", "https://example.com:8443/b", true},
		// the host first asked may redirect on itself, in scope or not
		{"https://192.0.2.10:8443/favicon.ico", "https://192.0.2.10:8443/static/favicon.ico", true},
		{"https://192.0.2.10:8443/favicon.ico", "https://192.0.2.11:8443/favicon.ico", false},
		{"https://192.0.2.10:8443/favicon.ico", "https://192.0.2.10:9443/favicon.ico", false},
		{"https://example.com/a", "https://www.example.net/a", false},
		{"https://example.com/a", "https://www.example.com:8443/a", false},
		{"https://example.com/a", "https://example.com:8443/a", false},
		{"https://example.com/a", "http://www.example.com:443/a", false},
		{"https://example.com/a", "ftp://www.example.com/a", false},
		{"https://example.com/a", "https:///a", false},
		{"https://example.com/a", "/a", false},
	} {
		first, err := url.Parse(c.first)
		if err != nil {
			t.Fatal(err)
		}
		next, err := url.Parse(c.next)
		if err != nil {
			t.Fatal(err)
		}
		if got := RedirectAllowed(first, next, inScope); got != c.want {
			t.Errorf("%s -> %s: allowed = %v, want %v", c.first, c.next, got, c.want)
		}
	}
	if RedirectAllowed(nil, nil, inScope) {
		t.Error("a redirect without URLs was allowed")
	}
}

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
		if got := RedirectLocation("http://example.com:8080/", tc.resp); got != tc.want {
			t.Errorf("%d %v = %q, want %q", tc.resp.StatusCode, tc.resp.Header, got, tc.want)
		}
	}
	if got := RedirectLocation("http://example.com:8080/", nil); got != "" {
		t.Errorf("no answer = %q", got)
	}
}

// probeWeb returns an active session scoped to example.com, its fake web,
// and an event of the session.
func probeWeb(t *testing.T) (*plugintest.Web, *et.Event) {
	t.Helper()

	sess := plugintest.NewSession(t)
	sess.Config().Active = true
	sess.Scope().AddDomain("example.com")
	return sess.Web(), &et.Event{Session: sess}
}

// redirect registers a handler that sends pattern's requests to target.
func redirect(web *plugintest.Web, pattern, target string) {
	web.Handle(pattern, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target, http.StatusMovedPermanently)
	})
}

// A web file an apex serves from another host in scope is read there, each
// host asked once.
func TestProbeBodyFollowsRedirectsInScope(t *testing.T) {
	web, e := probeWeb(t)
	redirect(web, "GET example.com/humans.txt", "https://www.example.com/team/humans.txt")
	redirect(web, "GET www.example.com/team/humans.txt", "/about/humans.txt")
	web.Reply("GET www.example.com/about/humans.txt", http.StatusOK, "/* TEAM */")

	body, err := ProbeBody(e, "example.com", "https://example.com/humans.txt", 1024)
	if err != nil || string(body) != "/* TEAM */" {
		t.Fatalf("body %q, %v", body, err)
	}
	want := []string{"GET example.com/humans.txt", "GET www.example.com/team/humans.txt",
		"GET www.example.com/about/humans.txt"}
	if got := web.Requests(); !slices.Equal(got, want) {
		t.Errorf("requests = %v, want %v", got, want)
	}
}

// A redirect that leaves the scope, or goes to a port nothing named, is an
// answer without the file: the host answered and no request follows it.
func TestProbeBodyStopsAtRedirectsOutOfScope(t *testing.T) {
	web, e := probeWeb(t)
	redirect(web, "GET example.com/away.txt", "https://www.example.net/away.txt")
	redirect(web, "GET example.com/port.txt", "https://www.example.com:8443/port.txt")
	redirect(web, "GET example.com/kind.txt", "ftp://www.example.com/kind.txt")
	web.Reply("GET www.example.net/away.txt", http.StatusOK, "another site's file")
	web.Reply("GET www.example.com/port.txt", http.StatusOK, "another service's file")

	for _, name := range []string{"away.txt", "port.txt", "kind.txt"} {
		body, err := ProbeBody(e, "example.com", "https://example.com/"+name, 1024)
		if body != nil || !errors.Is(err, ErrProbeAnswered) {
			t.Errorf("%s: body %q, err %v; want no file from a host that answered", name, body, err)
		}
	}
	want := []string{"GET example.com/away.txt", "GET example.com/port.txt", "GET example.com/kind.txt"}
	if got := web.Requests(); !slices.Equal(got, want) {
		t.Errorf("requests = %v, want %v", got, want)
	}
}

// A redirect loop ends after MaxRedirects redirects were followed.
func TestProbeBodyBoundsRedirects(t *testing.T) {
	web, e := probeWeb(t)
	redirect(web, "GET example.com/loop", "https://example.com/loop")

	if _, err := ProbeBody(e, "example.com", "https://example.com/loop", 1024); !errors.Is(err, ErrProbeAnswered) {
		t.Errorf("err = %v, want the host answered", err)
	}
	if got := len(web.Requests()); got != MaxRedirects+1 {
		t.Errorf("%d requests, want %d", got, MaxRedirects+1)
	}
}

// The host a redirect leads to not answering does not make the host first
// asked one that did not answer.
func TestProbeBodyRedirectToAHostThatIsDown(t *testing.T) {
	web, e := probeWeb(t)
	redirect(web, "GET example.com/robots.txt", "https://www.example.com/robots.txt")
	web.Down("www.example.com")

	_, err := ProbeBody(e, "example.com", "https://example.com/robots.txt", 1024)
	if !Answered(err) || err == nil {
		t.Errorf("err = %v, want an error of a host that answered", err)
	}
	web.Down("example.com")
	if _, err := ProbeBody(e, "example.com", "https://example.com/robots.txt", 1024); Answered(err) {
		t.Errorf("err = %v, want a host that did not answer", err)
	}
}

func TestScopedRedirects(t *testing.T) {
	web, e := probeWeb(t)
	redirect(web, "GET example.com/a.pdf", "https://docs.example.com/a.pdf")
	web.Reply("GET docs.example.com/a.pdf", http.StatusOK, "%PDF-1.4")
	redirect(web, "GET example.com/b.pdf", "https://www.example.org/b.pdf")
	redirect(web, "GET example.com/loop", "https://example.com/loop")

	var paced []string
	client := ScopedRedirects(e.Session.Clients().Probe,
		func(host string) bool { return HostInScope(e, host) },
		func(host string) error { paced = append(paced, host); return nil })

	status := func(raw string) int {
		resp, err := client.Get(raw)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := status("https://example.com/a.pdf"); got != http.StatusOK {
		t.Errorf("an in-scope redirect: status %d", got)
	}
	if got := status("https://example.com/b.pdf"); got != http.StatusMovedPermanently {
		t.Errorf("an out-of-scope redirect: status %d", got)
	}
	if !slices.Equal(paced, []string{"docs.example.com"}) {
		t.Errorf("paced = %v", paced)
	}

	before := len(web.Requests())
	if got := status("https://example.com/loop"); got != http.StatusMovedPermanently {
		t.Errorf("a redirect loop: status %d", got)
	}
	if got := len(web.Requests()) - before; got != MaxRedirects+1 {
		t.Errorf("a redirect loop took %d requests, want %d", got, MaxRedirects+1)
	}
	for _, req := range web.Requests() {
		if strings.Contains(req, "example.org") {
			t.Errorf("a request left the scope: %s", req)
		}
	}

	failing := ScopedRedirects(e.Session.Clients().Probe,
		func(string) bool { return true }, func(string) error { return errors.New("the session ended") })
	if resp, err := failing.Get("https://example.com/a.pdf"); err == nil {
		_ = resp.Body.Close()
		t.Error("a pacing error did not end the request")
	}
}

// A file a domain publishes about itself may be served by one other site,
// which may not hand the request on again.
func TestDelegatedRedirects(t *testing.T) {
	web, e := probeWeb(t)
	redirect(web, "GET example.com/ads.txt", "https://www.example.com/ads.txt")
	redirect(web, "GET www.example.com/ads.txt", "https://ads.example.net/example.com/ads.txt")
	web.Reply("GET ads.example.net/example.com/ads.txt", http.StatusOK, "served for the domain")
	redirect(web, "GET example.com/twice.txt", "https://ads.example.net/twice.txt")
	redirect(web, "GET ads.example.net/twice.txt", "https://ads.example.org/twice.txt")
	web.Reply("GET ads.example.org/twice.txt", http.StatusOK, "handed on again")
	redirect(web, "GET example.com/back.txt", "https://ads.example.net/back.txt")
	redirect(web, "GET ads.example.net/back.txt", "https://www.example.com/back.txt")
	web.Reply("GET www.example.com/back.txt", http.StatusOK, "handed back")
	redirect(web, "GET example.com/plain.txt", "http://ads.example.net/plain.txt")
	redirect(web, "GET example.com/port.txt", "https://ads.example.net:8443/port.txt")
	redirect(web, "GET example.com/loop.txt", "https://example.com/loop.txt")

	body, err := FetchDomainFile(e, "https://example.com/ads.txt", nil, 1024)
	if err != nil || string(body) != "served for the domain" {
		t.Errorf("a file another site serves for the domain: %q, %v", body, err)
	}
	for _, name := range []string{"twice.txt", "back.txt", "plain.txt", "port.txt", "loop.txt"} {
		if body, err := FetchDomainFile(e, "https://example.com/"+name, nil, 1024); err == nil {
			t.Errorf("%s was read: %q", name, body)
		}
	}
	for _, req := range web.Requests() {
		for _, never := range []string{"ads.example.org", "www.example.com/back.txt", "ads.example.net/plain.txt",
			"ads.example.net:8443"} {
			if strings.Contains(req, never) {
				t.Errorf("a request went where the file's site sent it on: %s", req)
			}
		}
	}

	// a data source's own redirects are followed as before
	redirect(web, "GET api.example.net/v1", "https://api.example.org/v2")
	redirect(web, "GET api.example.org/v2", "https://api.example.org/v3")
	web.Reply("GET api.example.org/v3", http.StatusOK, "data")
	if body, err := FetchBody(e, "https://api.example.net/v1", nil, 1024); err != nil || string(body) != "data" {
		t.Errorf("FetchBody: %q, %v", body, err)
	}
}
