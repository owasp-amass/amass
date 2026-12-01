// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import "testing"

func TestRobotsRules(t *testing.T) {
	r := parseRobotsRules(`# a comment
User-agent: SomeBot
Disallow: /

User-agent: OtherBot
User-agent: *
Disallow: /private
Allow: /private/open
Disallow: /*.json$
Disallow: /tmp/*/cache
Disallow:

Sitemap: https://www.example.com/sitemap.xml
`)
	for path, want := range map[string]bool{
		"/":                    true,
		"/about":               true,
		"/private":             false,
		"/private/notes":       false,
		"/private/open/page":   true, // the longer Allow wins
		"/data.json":           false,
		"/data.json?x=1":       true, // $ anchors the end
		"/tmp/a/b/cache/x":     false,
		"/tmp/cache":           true,
		"/somebot-only-page":   true,  // SomeBot's Disallow: / is not ours
		"/privatelyheld/thing": false, // a prefix
	} {
		if got := r.allows(path); got != want {
			t.Errorf("allows(%q) = %v, want %v", path, got, want)
		}
	}

	if disallowAll.allows("/") {
		t.Error("an unreadable robots.txt allowed a page")
	}
	if !(robotsRules{}).allows("/anything") {
		t.Error("no rules disallowed a page")
	}
	if tie := parseRobotsRules("User-agent: *\nDisallow: /page\nAllow: /page\n"); !tie.allows("/page") {
		t.Error("Allow did not win a tie")
	}
}
