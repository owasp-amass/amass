// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import "testing"

func TestWebFilesCatalog(t *testing.T) {
	c := WebFilesCatalog()
	if c.Robots.Path != "/robots.txt" || c.Sitemaps.DefaultPath != "/sitemap.xml" {
		t.Errorf("robots and sitemap paths = %q, %q", c.Robots.Path, c.Sitemaps.DefaultPath)
	}
	apple := c.AppAssociation.ApplePaths
	if len(apple) == 0 || apple[0] != "/.well-known/apple-app-site-association" {
		t.Errorf("the well-known apple-app-site-association path is not read first: %v", apple)
	}
	if len(c.CrossDomain.Paths) != len(c.CrossDomain.Sources) {
		t.Errorf("each cross-domain policy file needs its source: %v, %v", c.CrossDomain.Paths, c.CrossDomain.Sources)
	}

	for p, want := range map[string]bool{"/75/images/thumb/Thumbs.db": true, "/a/photo.JPG": true,
		"/about/": false, "/news/item.php": false, "/catalog.pdf": false, "/": false} {
		if c.Sitemaps.SkipsPage(p) != want {
			t.Errorf("SkipsPage(%q) = %v", p, !want)
		}
	}

	bad := c
	bad.Sitemaps.MaxPages = 0
	if bad.validate() == "" {
		t.Error("a sitemap catalog without a page cap passed validation")
	}

	// the status page's provider is the one whose CNAME dns_accounts.json reads
	sp := c.StatusPage
	if sp.Path != "/api/v2/components.json" ||
		DNSAccountOf(sp.Provider, DNSAccountCNAME, "abcd1234efgh.stspg-customer.com") != "abcd1234efgh" {
		t.Errorf("statuspage = %+v: its provider must be a dns_accounts.json CNAME provider", sp)
	}
	bad = c
	bad.StatusPage.Provider = ""
	if bad.validate() == "" {
		t.Error("a statuspage catalog without a provider passed validation")
	}
}
