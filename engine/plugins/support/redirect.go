// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"net/http"
	"net/url"
	"strings"

	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
)

// MaxRedirects bounds the redirects one probe of a target follows.
const MaxRedirects = 5

// NoRedirects returns a copy of client that answers with a redirect instead
// of following it.
func NoRedirects(client *http.Client) *http.Client {
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// ScopedRedirects returns a copy of client that follows a redirect only
// where RedirectAllowed lets a probe of the URL first asked go, at most
// MaxRedirects times, and answers with any other redirect instead of
// following it. pace is called with the host of each redirect followed,
// before the request is sent; its error ends the request.
func ScopedRedirects(client *http.Client, inScope func(host string) bool, pace func(host string) error) *http.Client {
	c := *client
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > MaxRedirects || !RedirectAllowed(via[0].URL, req.URL, inScope) {
			return http.ErrUseLastResponse
		}
		return pace(strings.ToLower(req.URL.Hostname()))
	}
	return &c
}

// DelegatedRedirects returns a copy of client for a file a domain publishes
// about itself and may have another site serve (ads.txt, security.txt). It
// follows a redirect where RedirectAllowed lets a probe go and, once, an
// https redirect to another site on its own port: the one hop the ads.txt
// specification allows. The site the file was handed to may not redirect
// again, and at most MaxRedirects are followed; any other redirect is the
// answer.
func DelegatedRedirects(client *http.Client, inScope func(host string) bool) *http.Client {
	c := *client
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		first, last := via[0].URL, via[len(via)-1].URL
		left := len(via) > 1 && !RedirectAllowed(first, last, inScope)
		away := req.URL.Scheme == "https" && req.URL.Hostname() != "" &&
			(req.URL.Port() == "" || req.URL.Port() == "443")
		if len(via) > MaxRedirects || left || (!RedirectAllowed(first, req.URL, inScope) && !away) {
			return http.ErrUseLastResponse
		}
		return nil
	}
	return &c
}

// RedirectAllowed reports whether a probe that first asked for one URL may
// follow a redirect to next: an http(s) URL on the host first asked or on a
// host inScope accepts, on the scheme's own port or on the host and port
// first asked. A request to a target then never leaves the scope, and never
// reaches a port of a host that nothing in the session named.
func RedirectAllowed(first, next *url.URL, inScope func(host string) bool) bool {
	if first == nil || next == nil || (next.Scheme != "https" && next.Scheme != "http") {
		return false
	}
	host := strings.ToLower(next.Hostname())
	if host == "" || (!strings.EqualFold(host, first.Hostname()) && !inScope(host)) {
		return false
	}

	port := next.Port()
	own := (next.Scheme == "https" && port == "443") || (next.Scheme == "http" && port == "80")
	return port == "" || own || strings.EqualFold(next.Host, first.Host)
}

// RedirectLocation returns the absolute http(s) URL a 3xx answer's Location
// header sends the client to, resolved against the URL that was asked for,
// or "".
func RedirectLocation(target string, resp *amasshttp.Response) string {
	if resp == nil || resp.StatusCode < 300 || resp.StatusCode > 399 {
		return ""
	}
	loc := strings.TrimSpace(http.Header(resp.Header).Get("Location"))
	base, err := url.Parse(target)
	if loc == "" || err != nil {
		return ""
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return ""
	}
	u := base.ResolveReference(ref)
	if (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return ""
	}
	return u.String()
}
