// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package http

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRequestWebPage(t *testing.T) {
	name := "caffix"
	pass := "OWASP"
	hkey := "OWASP-Leader"
	post := "Test Body"
	succ := "Success"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if username, password, ok := r.BasicAuth(); !ok || username != name || password != pass {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprint(w, "Authentication Failed")
			return
		}
		if val := r.Header.Get(hkey); val != name {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprint(w, "Header value was missing")
			return
		}
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprint(w, "Method was not POST")
			return
		}
		if in, err := io.ReadAll(r.Body); err != nil || string(in) != post {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprint(w, "POST body did not match")
			return
		}
		_, _ = fmt.Fprint(w, succ)
	}))
	defer ts.Close()

	resp, err := RequestWebPage(context.TODO(), DefaultClient, &Request{
		URL:  ts.URL,
		Auth: &BasicAuth{name, pass},
	})
	if err == nil && (resp.StatusCode == 200 || resp.Body == succ) {
		t.Error("Failed to detect the bad request")
	}

	resp, err = RequestWebPage(context.TODO(), DefaultClient, &Request{
		URL:    ts.URL,
		Method: "POST",
		Header: Header{hkey: []string{name}},
		Body:   post,
		Auth:   &BasicAuth{name, pass},
	})
	if err != nil || resp.StatusCode != 200 || resp.Body != succ {
		t.Error(resp.Status + ": " + resp.Body)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	resp, err = RequestWebPage(ctx, DefaultClient, &Request{URL: ts.URL})
	if err == nil || resp != nil {
		t.Error("Failed to detect the expired context")
	}
}

/*
func TestCrawl(t *testing.T) {
	re, err := regexp.Compile(amassdns.AnySubdomainRegexString())
	if err != nil {
		return
	}

	tests := []struct {
		name  string
		depth int
		want  []string
	}{
		{
			name:  "first page only",
			depth: 1,
			want:  []string{"example.com", "127.0.0.1"},
		},
		{
			name:  "first and second page",
			depth: 2,
			want: []string{"example.com", "127.0.0.1", "xml.owasp.org",
				"www.owasp.org", "www.example.com", "sub.example.com", "www.google.com"},
		},
		{
			name:  "all of the pages",
			depth: 0,
			want: []string{"example.com", "127.0.0.1", "xml.owasp.org",
				"www.owasp.org", "www.example.com", "sub.example.com",
				"www.google.com", "owasp.org", "img.owasp.org",
				"media.owasp.org", "static.owasp.org", "blogs.oracle.com"},
		},
	}

	ts := httptest.NewServer(http.FileServer(http.Dir("./static")))
	defer ts.Close()

	for _, test := range tests {
		got := stringset.New()
		defer got.Close()
		set := stringset.New(test.want...)
		defer set.Close()

		err := Crawl(context.Background(), ts.URL, []string{"127.0.0.1"}, test.depth, func(req *Request, resp *Response) {
			if u, err := url.Parse(req.URL); err == nil {
				got.Insert(CleanName(u.Hostname()))
			}
			got.InsertMany(re.FindAllString(resp.Body, -1)...)
		})
		if err != nil {
			t.Errorf("Failed to crawl the static web content: %s: %v", test.name, err)
			continue
		}

		set.Subtract(got)
		if set.Len() != 0 {
			t.Errorf("Test %s with max %d failed to discover the following names: %v\n", test.name, test.depth, set.Slice())
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	err = Crawl(ctx, ts.URL, []string{"127.0.0.1"}, 0, func(req *Request, resp *Response) {})
	if err != nil && err.Error() != "the context expired during the crawl of "+ts.URL {
		t.Error("Failed to catch the expired context during the crawl")
	}

	err = Crawl(ctx, ts.URL, []string{"127.0.0.1"}, 0, func(req *Request, resp *Response) {})
	if err != nil && err.Error() != "the context expired" {
		t.Error("Failed to catch the expired context before the crawl")
	}
}
*/

// Text that quotes a URL keeps its place and its ordinary parameters, and
// loses the credentials: a failed request's error is one such text.
func TestScrub(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"https://api.example.com/v2/search?domain=example.com&api_key=k123&limit=10",
			"https://api.example.com/v2/search?domain=example.com&api_key=REDACTED&limit=10"},
		{`Get "https://api.example.com/q?apikey=k123": context deadline exceeded`,
			`Get "https://api.example.com/q?apikey=REDACTED": context deadline exceeded`},
		{"https://api.example.com/host/192.0.2.1?key=k123", "https://api.example.com/host/192.0.2.1?key=REDACTED"},
		{"https://api.example.com/q?name=example.com&token=k123#top",
			"https://api.example.com/q?name=example.com&token=REDACTED#top"},
		{"https://user:k123@api.example.com/path", "https://user:REDACTED@api.example.com/path"},
		// parameters that only end in a credential's name, and plain text
		{"https://www.example.com/page?resumeKey=abc&monkey=1", "https://www.example.com/page?resumeKey=abc&monkey=1"},
		{"site crawled", "site crawled"},
	} {
		if got := Scrub(tc.in); got != tc.want {
			t.Errorf("Scrub(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := RequestWebPage(ctx, DefaultClient, &Request{URL: "http://127.0.0.1:9/q?domain=example.com&api_key=k123"})
	if err == nil || strings.Contains(err.Error(), "k123") || !strings.Contains(err.Error(), "domain=example.com") {
		t.Errorf("a failed request's error = %v", err)
	}
}

// A response body is read up to the request's limit and no further: a longer
// one fails the request, or is cut at the limit when the request asks for
// its start.
func TestResponseBodyLimit(t *testing.T) {
	const size = 2000
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, strings.Repeat("a", size))
	}))
	defer ts.Close()

	ctx := context.Background()
	resp, err := RequestWebPage(ctx, DefaultClient, &Request{URL: ts.URL, MaxBytes: size / 2})
	if !errors.Is(err, ErrBodyTooLarge) || resp != nil {
		t.Errorf("a body past the limit gave %v, %v", resp, err)
	}

	resp, err = RequestWebPage(ctx, DefaultClient, &Request{URL: ts.URL, MaxBytes: size / 2, Truncate: true})
	if err != nil || resp == nil || len(resp.Body) != size/2 || resp.Length != size/2 || !resp.Truncated {
		t.Fatalf("a truncated body gave %v", err)
	}

	// a body of exactly the limit, and one under the default, is whole
	for _, limit := range []int64{size, 0} {
		resp, err = RequestWebPage(ctx, DefaultClient, &Request{URL: ts.URL, MaxBytes: limit})
		if err != nil || resp == nil || len(resp.Body) != size || resp.Truncated {
			t.Errorf("limit %d: a body within the limit gave %v", limit, err)
		}
	}
}

func TestCleanName(t *testing.T) {
	tests := []struct {
		data string
		want string
	}{
		{
			data: "3aowasp.org",
			want: "owasp.org",
		},
		{
			data: "http://www.owasp.org/index.html",
			want: "www.owasp.org",
		},
		{
			data: "-Sub.OWASP.org.",
			want: "sub.owasp.org",
		},
		{
			data: "http://www.owasp.org/index.html",
			want: "www.owasp.org",
		},
		{
			data: "http://blackhat2018.owasp.org/index.html",
			want: "blackhat2018.owasp.org",
		},
	}

	for _, test := range tests {
		if got := CleanName(test.data); got != test.want {
			t.Errorf("Got: %s, Want: %s", got, test.want)
		}
	}
}
