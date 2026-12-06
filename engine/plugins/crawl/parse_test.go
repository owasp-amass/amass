// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"slices"
	"testing"
)

const page = `<!doctype html><html><head>
<title>  Example
  Home </title>
<link rel="stylesheet" href="/style.css">
<script src="/app.js"></script>
<meta http-equiv="refresh" content="30; url=/news">
</head><body>
<a href="/about#team">About</a>
<a href="HTTPS://WWW.Example.COM:443/contact">Contact</a>
<a href="mailto:info@example.com">Mail</a>
<a href="mailto:help@example.com,%20press@example.com?subject=Hello">Team</a>
<a href="mailto:info@example.com?subject=Again">Mail again</a>
<a href="tel:+1-315-555-0100">Call</a>
<a href="javascript:void(0)">Nothing</a>
<a href="docs/report.pdf">Report</a>
<iframe src="https://video.example.org/embed/1"></iframe>
<form action="/login" method="post"><input name="user"><input type="password" name="pass"></form>
<form><input name="q"></form>
</body></html>`

func TestParsePage(t *testing.T) {
	var p Page
	parsePage("https://www.example.com/", []byte(page), 100, &p)

	if p.Title != "Example Home" {
		t.Errorf("title = %q", p.Title)
	}
	var gen Page
	parsePage("https://www.example.com/", []byte(`<head><meta name="Generator" content=" Example  CMS 4.2 ">`+
		`<meta name="generator" content="Other 1.0"></head>`), 100, &gen)
	if gen.Generator != "Example CMS 4.2" {
		t.Errorf("generator = %q", gen.Generator)
	}
	wantLinks := []string{"https://www.example.com/style.css", "https://www.example.com/news",
		"https://www.example.com/about", "https://www.example.com/contact",
		"https://www.example.com/docs/report.pdf", "https://video.example.org/embed/1"}
	if !slices.Equal(p.Links, wantLinks) {
		t.Errorf("links = %v", p.Links)
	}
	if !slices.Equal(p.Scripts, []string{"https://www.example.com/app.js"}) {
		t.Errorf("scripts = %v", p.Scripts)
	}
	if !slices.Equal(p.Unpinned, []string{"https://www.example.com/app.js"}) {
		t.Errorf("unpinned = %v", p.Unpinned)
	}
	var pinned Page
	parsePage("https://www.example.com/", []byte(`<script src="https://cdn.example.net/a.js" `+
		`integrity="sha384-abc" crossorigin="anonymous"></script><script src="https://cdn.example.net/b.js">`+
		`</script>`), 100, &pinned)
	if !slices.Equal(pinned.Scripts, []string{"https://cdn.example.net/a.js", "https://cdn.example.net/b.js"}) ||
		!slices.Equal(pinned.Unpinned, []string{"https://cdn.example.net/b.js"}) {
		t.Errorf("scripts %v, unpinned %v", pinned.Scripts, pinned.Unpinned)
	}
	if len(p.Forms) != 2 || p.Forms[0] != (Form{Action: "https://www.example.com/login", Method: "POST",
		Password: true}) || p.Forms[1].Password || p.Forms[1].Action != "https://www.example.com/" {
		t.Errorf("forms = %+v", p.Forms)
	}

	if !slices.Equal(p.Emails, []string{"info@example.com", "help@example.com", "press@example.com"}) ||
		!slices.Equal(p.Phones, []string{"+1-315-555-0100"}) {
		t.Errorf("emails = %v, phones = %v", p.Emails, p.Phones)
	}

	var capped Page
	parsePage("https://www.example.com/", []byte(page), 2, &capped)
	if len(capped.Links)+len(capped.Scripts) != 2 {
		t.Errorf("capped at 2: links %v scripts %v", capped.Links, capped.Scripts)
	}
}

func TestParsePageBase(t *testing.T) {
	var p Page
	parsePage("https://www.example.com/a/b", []byte(`<base href="https://cdn.example.com/x/"><a href="y">y</a>`),
		10, &p)
	if !slices.Equal(p.Links, []string{"https://cdn.example.com/x/y"}) {
		t.Errorf("links = %v", p.Links)
	}
}

// A page's canonical URL is its link rel=canonical, or else its og:url.
func TestParsePageCanonical(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`<link rel="Canonical" href="/home"><meta property="og:url" content="https://og.example.com/">`,
			"https://www.example.com/home"},
		{`<meta property="og:url" content="https://og.example.com/x">`, "https://og.example.com/x"},
		{`<link rel="stylesheet" href="/s.css">`, ""},
	} {
		var p Page
		parsePage("https://www.example.com/", []byte(tc.body), 10, &p)
		if p.Canonical != tc.want {
			t.Errorf("%s: canonical = %q, want %q", tc.body, p.Canonical, tc.want)
		}
	}
}
