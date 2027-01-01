// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package fingerprint

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestPageNotices(t *testing.T) {
	body := `<html><head><script type="application/ld+json">{"@context":"https://schema.org",
		"@type":"CollegeOrUniversity","name":"Acme University","url":"https://acme.example/"}</script>
		<style>.c:before{content:"©"}</style></head><body><nav>Home</nav>
		<footer><p>&copy; 2025 Acme University. All rights reserved. | <a href="/privacy">Privacy</a></p>
		<p>Site by Example Studio, Copyright 2019&ndash;2024 Example Studio LLC</p></footer></body></html>`

	copyright, names := PageNotices(body)
	want := []string{"© 2025 Acme University", "Copyright 2019–2024 Example Studio LLC"}
	if !slices.Equal(copyright, want) {
		t.Errorf("copyright = %q, want %q", copyright, want)
	}
	if !slices.Equal(names, []string{"Acme University"}) {
		t.Errorf("schema.org names = %q", names)
	}

	if c, n := PageNotices("<p>no notice here</p>"); c != nil || n != nil {
		t.Errorf("a page without notices: %q, %q", c, n)
	}
}

// A notice cut at its length ends with a whole character, whatever it is
// written in: half a one cannot be stored.
func TestPageNoticesEndWithAWholeCharacter(t *testing.T) {
	for _, c := range []string{"é", "大", "𝒜"} {
		for lead := range len(c) {
			name := strings.Repeat("a", lead) + strings.Repeat(c, noticeLength)
			copyright, _ := PageNotices("<footer>&copy; " + name + "</footer>")
			if len(copyright) != 1 || !utf8.ValidString(copyright[0]) {
				t.Errorf("%q after %d letters gives %q", c, lead, copyright)
			}
		}
	}
}
