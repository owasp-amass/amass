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

// A long notice is kept within its bound, and a multi-byte character that
// straddles that bound is dropped rather than left half cut, so the stored
// excerpt is always valid UTF-8 (the same guarantee PageTitle gives).
func TestPageNoticesTruncatesOnRuneBoundary(t *testing.T) {
	// "é" is two bytes; place it so the cut at noticeLength falls inside it.
	body := "©" + strings.Repeat("a", noticeLength-1) + "é" + strings.Repeat("a", 20)

	copyright, _ := PageNotices(body)
	if len(copyright) != 1 {
		t.Fatalf("copyright = %q, want one notice", copyright)
	}
	if !utf8.ValidString(copyright[0]) {
		t.Fatalf("notice was cut inside a character: %q", copyright[0])
	}
}
