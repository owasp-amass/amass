// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"slices"
	"testing"
)

// A page's anchors are read as absolute http(s) URLs, once each, in order,
// up to the limit; scripts, mail links and fragments are not links.
func TestPageLinks(t *testing.T) {
	body := `<html><body>
<a href="/about">About</a>
<a href="https://Athletics.Example.com#top">Athletics</a>
<a href="https://athletics.example.com/">again</a>
<area href="http://acme.example/map">
<a href="mailto:info@example.com">mail</a>
<a href="javascript:void(0)">js</a>
<script src="https://cdn.example.net/x.js"></script>
<a>no href</a>
<a href="https://third.example.org/">third</a>
</body></html>`

	got := PageLinks("https://example.com/", body, 10)
	want := []string{"https://example.com/about", "https://athletics.example.com/", "http://acme.example/map",
		"https://third.example.org/"}
	if !slices.Equal(got, want) {
		t.Errorf("links = %v, want %v", got, want)
	}
	if got := PageLinks("https://example.com/", body, 2); len(got) != 2 {
		t.Errorf("limited links = %v, want 2", got)
	}
	if PageLinks("://bad", body, 10) != nil {
		t.Error("links from a page with no base")
	}
}
