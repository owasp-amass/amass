// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package fingerprint

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// A page a web server sent is read for its title, its software, its
// analytics identifiers and its notices, whatever it holds. The title is
// kept within its bound and is text when the page was: a title cut at the
// bound is not left with half a character. The seeds run with the other tests, and
// `go test -fuzz=<name>` searches on.
func FuzzPage(f *testing.F) {
	f.Add("<html><head><title> Example  Portal </title></head><body>&copy; 2026 Example Corp.</body></html>")
	f.Add("<title>" + strings.Repeat("é", 150) + "</title>")
	f.Add("<title>" + strings.Repeat("x", 199) + "日本語</title>")
	f.Add("<TITLE>a&amp;b&#x4e2d;&#xD800;&bogus;</TITLE><title>second</title>")
	f.Add("<title>unclosed")
	f.Add("<script>gtag('config', 'G-ABCDE12345'); ga('create', 'UA-123456-1');</script>" +
		"<meta name=\"generator\" content=\"Example CMS 1.2\">")
	f.Add("")

	f.Fuzz(func(t *testing.T, body string) {
		title := PageTitle(body)
		if len(title) > maxTitle {
			t.Fatalf("a title of %d bytes, past the bound of %d", len(title), maxTitle)
		}
		if title != strings.TrimSpace(title) {
			t.Fatalf("the title keeps white space around it: %q", title)
		}
		if utf8.ValidString(body) && !utf8.ValidString(title) {
			t.Fatalf("a title was cut inside a character: %q", title)
		}
		_ = FromHTTP(nil, body)
		_ = AnalyticsIDs(body)
		_, _ = PageNotices(body)
		_ = BodyHash(body)
	})
}
