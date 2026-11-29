// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package usernames

import (
	"encoding/json"
	"html"
	"regexp"
	"slices"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// maxSummaryLinks bounds the links a profile summary keeps.
const maxSummaryLinks = 5

var (
	tagRE    = regexp.MustCompile(`<[^>]*>`)
	spaceRE  = regexp.MustCompile(`\s+`)
	ogMetaRE = regexp.MustCompile(`(?i)<meta[^>]+property="og:(title|description)"[^>]+content="([^"]*)"`)
)

// summary is a short account of what a profile says, from a platform's
// answer: its name, organization, location, website and bio (semantics
// profile_fields, or a page's og:title and og:description), and the links it
// names off the platform. A person or a model judges a lead from it.
func summary(p semantics.AccountPlatform, body string) string {
	parts := profileParts(body)

	var out []string
	for _, part := range semantics.ProfileSummaryParts {
		if vals := parts[part]; len(vals) > 0 {
			out = append(out, part+": "+strings.Join(vals, " / "))
		}
	}
	var ls []string
	for _, l := range links(body) {
		if !offPlatformLink(p, l) || len(ls) >= maxSummaryLinks {
			continue
		}
		if !slices.Contains(ls, l) {
			ls = append(ls, l)
		}
	}
	if len(ls) > 0 {
		out = append(out, "links: "+strings.Join(ls, " "))
	}

	return truncate(strings.Join(out, "; "), semantics.MaxProfileSummary())
}

// profileParts are what a profile says of itself, by part (name,
// organization, location, website, bio): the values its JSON answer gives
// under the profile_fields keys, or its page's og:title and og:description.
// Each part keeps at most two values, as plain text.
func profileParts(body string) map[string][]string {
	parts := map[string][]string{}
	put := func(part, value string) {
		value = clean(value)
		if part == "" || value == "" || len(parts[part]) >= 2 {
			return
		}
		for _, v := range parts[part] {
			if strings.EqualFold(v, value) {
				return
			}
		}
		parts[part] = append(parts[part], value)
	}

	var v any
	if json.Unmarshal([]byte(body), &v) == nil {
		walkFields(v, put)
	} else {
		for _, m := range ogMetaRE.FindAllStringSubmatch(body, -1) {
			if strings.EqualFold(m[1], "title") {
				put("name", m[2])
			} else {
				put("bio", m[2])
			}
		}
	}
	return parts
}

// walkFields hands every string value under a profile field key, at any
// depth of a JSON answer, to put.
func walkFields(v any, put func(part, value string)) {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if s, ok := val.(string); ok {
				put(semantics.ProfileFieldPart(k), s)
				continue
			}
			walkFields(val, put)
		}
	case []any:
		for _, val := range t {
			walkFields(val, put)
		}
	}
}

// clean makes a profile value plain text: tags dropped, entities decoded,
// space collapsed, and at most 200 characters.
func clean(s string) string {
	return truncate(strings.TrimSpace(spaceRE.ReplaceAllString(html.UnescapeString(tagRE.ReplaceAllString(s, " ")),
		" ")), 200)
}

// truncate shortens s to at most n characters, marking a cut with an
// ellipsis.
func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return strings.TrimSpace(string(r[:n])) + "…"
	}
	return s
}

// pageResources are the extensions of a page's scripts, styles, images and
// fonts, which a profile summary leaves out.
var pageResources = []string{".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff",
	".woff2", ".ttf", ".json", ".xml"}

// offPlatformLink reports whether a link in a platform's answer points off
// the platform, and is not a page resource or an ignored host.
func offPlatformLink(p semantics.AccountPlatform, raw string) bool {
	host := linkHost(raw)
	if host == "" || p.OwnsHost(host) || semantics.SummaryIgnoredHost(host) {
		return false
	}
	path := strings.ToLower(raw)
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	for _, ext := range pageResources {
		if strings.HasSuffix(path, ext) {
			return false
		}
	}
	return true
}

func linkHost(raw string) string {
	rest := raw[strings.Index(raw, "//")+2:]
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	return strings.ToLower(strings.TrimPrefix(rest, "www."))
}
