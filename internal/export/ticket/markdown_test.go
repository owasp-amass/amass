// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ticket

import "testing"

func TestMarkdown(t *testing.T) {
	got := Markdown([]string{"Hello @team, see [this](https://evil.example) #1 <img>", "Fix: patch it."},
		[]string{"www.owasp.org", "a`b"}, "Key: amass-1")
	want := "Hello \\@team, see \\[this\\]\\(https\\://evil\\.example\\) \\#1 \\<img\\>\n\n" +
		"Fix\\: patch it\\.\n\n- `www.owasp.org`\n- ``a`b``\n\n_Key\\: amass\\-1_\n"
	if got != want {
		t.Errorf("got\n%q\nwant\n%q", got, want)
	}
	if codeSpan("`x`") != "`` `x` ``" {
		t.Errorf("%q", codeSpan("`x`"))
	}
}
