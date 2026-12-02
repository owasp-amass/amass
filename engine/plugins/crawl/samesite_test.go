// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"fmt"
	"slices"
	"testing"
)

// sitePage is host's home page: a title, a body that carries a token of its
// own, links to n of its own pages and one link to another host.
func sitePage(host, token string, n int) Page {
	p := Page{URL: "https://" + host + "/", Title: "Example University",
		Body: []byte("<html><a href=\"https://" + host + "/\">Home</a> form-" + token + "</html>")}
	for i := range n {
		p.Links = append(p.Links, fmt.Sprintf("https://%s/page-%d?session=%s", host, i, token))
	}
	p.Links = append(p.Links, "https://cdn.example.org/site.css?v="+token)
	return p
}

func shared(a, b []string) bool {
	return slices.ContainsFunc(a, func(k string) bool { return slices.Contains(b, k) })
}

// Two hosts' first pages are the same page when their bodies match once each
// host's name is left out, or when their title and link targets match though
// the bodies carry tokens of their own; a page with few links is told by its
// body alone, and a different set of links is a different page.
func TestSiteKeys(t *testing.T) {
	const minLinks = 10
	www := siteKeys("www.example.com", sitePage("www.example.com", "aaa", 12), minLinks)
	alias := siteKeys("alias.example.com", sitePage("alias.example.com", "bbb", 12), minLinks)
	if len(www) != 2 || len(alias) != 2 || www[0] == alias[0] || www[1] != alias[1] {
		t.Errorf("copies of a site with their own tokens: keys %v and %v, want only the second shared", www, alias)
	}

	same := siteKeys("alias.example.com", sitePage("alias.example.com", "aaa", 12), minLinks)
	if www[0] != same[0] {
		t.Error("copies of a site with the same bytes do not share the body key")
	}

	other := siteKeys("other.example.com", sitePage("other.example.com", "ccc", 13), minLinks)
	if shared(www, other) {
		t.Errorf("a page with another set of links shares a key: %v and %v", www, other)
	}

	small := siteKeys("www.example.com", sitePage("www.example.com", "aaa", 3), minLinks)
	smallAlias := siteKeys("alias.example.com", sitePage("alias.example.com", "bbb", 3), minLinks)
	if len(small) != 1 || shared(small, smallAlias) {
		t.Errorf("pages with few links: keys %v and %v, want one body key each and none shared", small, smallAlias)
	}
}
