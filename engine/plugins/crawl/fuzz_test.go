// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

// The parsers below read what a web server sent. Each fuzz test holds its
// parser to what the rest of the crawler relies on, whatever the input; the
// seeds run with the other tests, and `go test -fuzz=<name>` searches on.

// robotsReference is robotsMatch as a regular expression: the pattern is a
// prefix in which * matches any run of characters and a final $ the end.
func robotsReference(pattern, path string) bool {
	anchored := strings.HasSuffix(pattern, "$")
	parts := strings.Split(strings.TrimSuffix(pattern, "$"), "*")
	for i, p := range parts {
		parts[i] = regexp.QuoteMeta(p)
	}
	expr := "(?s)^" + strings.Join(parts, ".*")
	if anchored {
		expr += "$"
	}
	return regexp.MustCompile(expr).MatchString(path)
}

func FuzzRobotsMatch(f *testing.F) {
	for _, seed := range [][2]string{
		{"/private", "/private/x"}, {"/*.php$", "/index.php"}, {"/*.php$", "/index.php?x=1"},
		{"/a*b*c", "/aXbXc/more"}, {"/a*b*c$", "/abcbc"}, {"*", ""}, {"$", ""}, {"/**$", "/"},
		{"/fish*.php", "/fish.php"}, {"/a*a*a$", "/aa"}, {"", "/"},
	} {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(func(t *testing.T, pattern, path string) {
		got := robotsMatch(pattern, path)
		// the reference reads text; bytes that are not text are only
		// checked for not failing
		if !utf8.ValidString(pattern) || !utf8.ValidString(path) || len(pattern) > 256 {
			return
		}
		if want := robotsReference(pattern, path); got != want {
			t.Errorf("robotsMatch(%q, %q) = %v, want %v", pattern, path, got, want)
		}
	})
}

func FuzzRobotsRules(f *testing.F) {
	f.Add("User-agent: *\nDisallow: /private\nAllow: /private/open\n", "/private/open/x")
	f.Add("User-agent: other\nDisallow: /\n\nUser-agent: *\nDisallow:\n", "/")
	f.Add("user-agent:*\r\ndisallow: /*.pdf$ # documents\r\n", "/a.pdf")
	f.Add("Disallow: /before-any-group\n", "/before-any-group")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, body, path string) {
		rules := parseRobotsRules(body)
		for _, rule := range rules.rules {
			if rule.pattern == "" {
				t.Errorf("an empty rule was kept from %q", body)
			}
		}
		allowed := rules.allows(path)
		if len(rules.rules) == 0 && !allowed {
			t.Errorf("no rules, and %q is not allowed", path)
		}
		if disallowAll.allows(path) {
			t.Errorf("an unreadable robots.txt allowed %q", path)
		}
	})
}

func FuzzParsePage(f *testing.F) {
	const maxLinks = 16

	for _, seed := range []string{
		`<html><head><title> Example  Portal </title><base href="/app/"></head><body><a href="a">a</a></body></html>`,
		`<a href="mailto:hostmaster@example.com,%20admin@example.com?subject=hi">mail</a><a href="tel:+1-202-555-0100">call</a>`,
		`<meta http-equiv="refresh" content="0; url='https://www.example.com/next'"><meta name="generator" content="Example CMS 1.2">`,
		`<link rel="canonical" href="https://www.example.com/"><meta property="og:url" content="/og">`,
		`<form action="/login" method="post"><input type="password"></form><form><form>`,
		`<script src="//cdn.example.net/app.js"></script><iframe src="javascript:alert(1)"></iframe><a href="#top">`,
		`<a href="http://[::1]:namedport/">bad</a><a href="%zz">bad</a><base href="://"><a href="x">`,
		"<title>\x00\xff</title><a href=\"\x7f\">",
		``,
	} {
		f.Add("https://www.example.com/dir/page", seed)
	}
	f.Add("://not a url", `<a href="/x">`)
	f.Add("mailto:someone@example.com", `<a href="x">`)

	f.Fuzz(func(t *testing.T, pageURL, body string) {
		var p Page
		parsePage(pageURL, []byte(body), maxLinks, &p)

		if n := len(p.Links) + len(p.Scripts); n > maxLinks {
			t.Errorf("%d links and scripts, more than the limit of %d", n, maxLinks)
		}
		if n := len(p.Emails) + len(p.Phones); n > maxLinks {
			t.Errorf("%d addresses and numbers, more than the limit of %d", n, maxLinks)
		}
		if len(p.Forms) > maxLinks {
			t.Errorf("%d forms, more than the limit of %d", len(p.Forms), maxLinks)
		}

		seen := map[string]bool{}
		for _, u := range append(append([]string{}, p.Links...), p.Scripts...) {
			if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
				t.Errorf("%q was kept as a link", u)
			}
			if seen[u] {
				t.Errorf("%q was kept twice", u)
			}
			seen[u] = true
		}
		if c := p.Canonical; c != "" && !strings.HasPrefix(c, "http://") && !strings.HasPrefix(c, "https://") {
			t.Errorf("%q was kept as the canonical URL", c)
		}
		for _, form := range p.Forms {
			if form.Method == "" {
				t.Error("a form without a method was kept")
			}
		}
		for _, v := range append(append([]string{}, p.Emails...), p.Phones...) {
			if strings.TrimSpace(v) != v || v == "" {
				t.Errorf("%q was kept as an address or number", v)
			}
		}
	})
}
