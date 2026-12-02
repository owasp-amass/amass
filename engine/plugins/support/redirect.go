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

// RedirectAllowed reports whether a probe that first asked for one URL may
// follow a redirect to next: an http(s) URL on a host inScope accepts, on
// the scheme's own port or on the host and port first asked. A request to a
// target then never leaves the scope, and never reaches a port of a host
// that nothing in the session named.
func RedirectAllowed(first, next *url.URL, inScope func(host string) bool) bool {
	if first == nil || next == nil || (next.Scheme != "https" && next.Scheme != "http") {
		return false
	}
	host := strings.ToLower(next.Hostname())
	if host == "" || !inScope(host) {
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
