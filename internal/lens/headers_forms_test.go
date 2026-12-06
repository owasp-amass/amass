// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"slices"
	"strings"
	"testing"
)

// The crawled pages' outside scripts loaded without an integrity hash, and
// their forms that post off-site or over plain HTTP, are findings; the
// organization's own scripts and forms posting to its own domains are not.
func TestCrawledSiteScriptsAndForms(t *testing.T) {
	own := map[string]bool{"owasp.org": true, "owaspfoundation.org": true}
	pages := []crawledResponse{
		{URL: "https://www.owasp.org/", Path: "/", httpAnswer: httpAnswer{Status: 200},
			Unpinned: []string{"https://cdn.example.net/lib.js", "https://static.owaspfoundation.org/app.js"},
			Forms: []string{"GET https://www.owasp.org/search", "POST https://pay.example.com/checkout?token=s3cret",
				"POST https://donate.owaspfoundation.org/give"}},
		{URL: "https://www.owasp.org/events", Path: "/events", httpAnswer: httpAnswer{Status: 200},
			Unpinned: []string{"https://cdn.example.net/lib.js"},
			Forms:    []string{"POST http://www.owasp.org/register"}},
		// an answer that was not a page counts for neither
		{URL: "https://www.owasp.org/gone", Path: "/gone", httpAnswer: httpAnswer{Status: 404},
			Unpinned: []string{"https://cdn.example.net/old.js"}, Forms: []string{"POST http://old.example.com/"}},
	}
	site, gaps := crawledSite("www.owasp.org", pages, false, own)

	if !slices.Equal(site.UnpinnedScripts, []string{"https://cdn.example.net/lib.js"}) || site.UnpinnedPages != 2 {
		t.Errorf("unpinned %v on %d pages", site.UnpinnedScripts, site.UnpinnedPages)
	}
	if !slices.Equal(site.OffSiteForms, []string{"POST https://pay.example.com/checkout?token=xxxxx"}) {
		t.Errorf("off-site forms %v", site.OffSiteForms)
	}
	if !slices.Equal(site.PlaintextForms, []string{"POST http://www.owasp.org/register"}) {
		t.Errorf("plain-HTTP forms %v", site.PlaintextForms)
	}

	kinds := map[string]string{}
	for _, g := range gaps {
		kinds[g.kind] = g.detail
	}
	for kind, want := range map[string]string{
		HeaderUnpinnedScript: "2 crawled page(s), such as /, load 1 script(s)",
		HeaderFormOffSite:    "such as one on / (POST https://pay.example.com/checkout?token=xxxxx)",
		HeaderFormPlaintext:  "such as one on /events (POST http://www.owasp.org/register)",
	} {
		if !strings.Contains(kinds[kind], want) {
			t.Errorf("%s = %q, want %q", kind, kinds[kind], want)
		}
	}
}
