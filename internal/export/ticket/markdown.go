// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ticket

import "strings"

// Markdown writes paragraphs, a list and a closing line as Markdown that
// GitHub and GitLab show as written. What a ticket says comes partly from
// what other parties wrote (names, banners), so nothing in it is taken as
// markup: a paragraph's Markdown characters are escaped, so that no link,
// image, heading or mention (@someone, #123) is made, and each listed
// item is a code span.
func Markdown(paragraphs, list []string, closing string) string {
	var b strings.Builder
	for _, p := range paragraphs {
		b.WriteString(plainMarkdown(p) + "\n\n")
	}
	for _, item := range list {
		b.WriteString("- " + codeSpan(item) + "\n")
	}
	if len(list) > 0 {
		b.WriteString("\n")
	}
	if closing = strings.TrimSpace(closing); closing != "" {
		b.WriteString("_" + plainMarkdown(closing) + "_\n")
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}

// markdownSpecial are the characters Markdown, or a site's own
// references (@user, #issue, !merge-request, ~label), read as more than
// themselves.
const markdownSpecial = "\\`*_{}[]()<>#+-.!|@~&$%:"

// plainMarkdown is text on one line with every character Markdown or a
// site's references read escaped.
func plainMarkdown(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	var b strings.Builder
	for _, r := range text {
		if strings.ContainsRune(markdownSpecial, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// codeSpan is text as a code span: a run of backticks longer than any in
// it fences it, so that nothing inside is read as Markdown.
func codeSpan(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	longest, run := 0, 0
	for _, r := range text {
		if r == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", longest+1)
	if strings.HasPrefix(text, "`") || strings.HasSuffix(text, "`") {
		return fence + " " + text + " " + fence
	}
	return fence + text + fence
}
