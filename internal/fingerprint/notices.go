// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package fingerprint

import (
	"html"
	"regexp"
	"strings"
)

// Page notices: what a page says about who publishes it. They are kept as
// short excerpts (File properties), so a page read once, such as a
// candidate's archived homepage, can still be matched to an organization's
// names later without storing the page.
const (
	// PropCopyrightNotice holds a copyright notice of a page: its marker
	// and the text after it.
	PropCopyrightNotice = "copyright_notice"
	// PropSchemaOrgName holds a name the page's schema.org Organization
	// markup gives.
	PropSchemaOrgName = "schema_org_name"

	// maxNotices is the most notices of each kind kept from one page.
	maxNotices = 3
	// noticeLength is the most characters kept after a copyright marker.
	noticeLength = 100
	// noticeWindow is how far from an Organization type its name may be.
	noticeWindow = 400
)

var (
	noticeTags  = regexp.MustCompile(`(?s)<script.*?</script>|<style.*?</style>|<[^>]*>`)
	noticeSpace = regexp.MustCompile(`\s+`)
	// noticeMarker finds a copyright marker: ©, (c) or the word.
	noticeMarker = regexp.MustCompile(`(?i)©|\(c\)|\bcopyright\b`)
	// noticeEnd ends a notice where a footer moves on.
	noticeEnd = regexp.MustCompile(`(?i)\ball rights reserved\b|\||·|•|\bprivacy\b|\bterms\b`)
	// noticeOrgType finds a schema.org Organization type in JSON-LD.
	noticeOrgType = regexp.MustCompile(`(?i)"@type"\s*:\s*"(?:Organization|Corporation|CollegeOrUniversity|` +
		`EducationalOrganization|GovernmentOrganization|NGO|NewsMediaOrganization|MedicalOrganization|` +
		`LocalBusiness|SportsOrganization|SportsTeam)"`)
	noticeOrgName = regexp.MustCompile(`"name"\s*:\s*"([^"\\]{2,120})"`)
)

// PageNotices returns a page's copyright notices, each its marker and up to
// noticeLength characters after it up to where the footer moves on, and the
// names its schema.org Organization markup gives; at most maxNotices of
// each, in page order.
func PageNotices(body string) (copyright, orgNames []string) {
	if body == "" {
		return nil, nil
	}

	text := html.UnescapeString(noticeTags.ReplaceAllString(body, " "))
	text = strings.TrimSpace(noticeSpace.ReplaceAllString(text, " "))
	for _, loc := range noticeMarker.FindAllStringIndex(text, -1) {
		if len(copyright) >= maxNotices {
			break
		}
		rest := text[loc[1]:]
		if len(rest) > noticeLength {
			// the cut can fall inside a character: what is left of it goes
			rest = strings.ToValidUTF8(rest[:noticeLength], "")
		}
		if end := noticeEnd.FindStringIndex(rest); end != nil {
			rest = rest[:end[0]]
		}
		rest = strings.Trim(strings.TrimSpace(rest), ".,;:-")
		if rest == "" {
			continue
		}
		notice := text[loc[0]:loc[1]] + " " + rest
		if !containsFold(copyright, notice) {
			copyright = append(copyright, notice)
		}
	}

	for _, loc := range noticeOrgType.FindAllStringIndex(body, -1) {
		if len(orgNames) >= maxNotices {
			break
		}
		lo, hi := max(0, loc[0]-noticeWindow), min(len(body), loc[1]+noticeWindow)
		if m := noticeOrgName.FindStringSubmatch(body[lo:hi]); m != nil {
			if n := strings.TrimSpace(html.UnescapeString(m[1])); n != "" && !containsFold(orgNames, n) {
				orgNames = append(orgNames, n)
			}
		}
	}
	return copyright, orgNames
}

func containsFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}
