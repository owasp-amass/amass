// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package usernames

import (
	"slices"
	"strings"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// maxSummaryLinks bounds the links a profile summary keeps.
const maxSummaryLinks = 5

// summary is a short account of what a profile says, from a platform's
// answer: its name, organization, location, website and bio (semantics
// profile_fields, or a page's og:title and og:description), and the links it
// names off the platform. A person or a model judges a lead from it.
func summary(p semantics.AccountPlatform, body string) string {
	parts := support.ProfileParts(body)

	var out []string
	for _, part := range semantics.ProfileSummaryParts {
		if vals := parts[part]; len(vals) > 0 {
			out = append(out, part+": "+strings.Join(vals, " / "))
		}
	}
	var ls []string
	for _, l := range support.ProfileLinks(body) {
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

	return support.Truncate(strings.Join(out, "; "), semantics.MaxProfileSummary())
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
