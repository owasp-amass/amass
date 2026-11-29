// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"encoding/json"
	"html"
	"regexp"
	"strings"

	"github.com/owasp-amass/amass/v5/config"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	oamcon "github.com/owasp-amass/open-asset-model/contact"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// What a public profile (a platform account, a code-host organization, a
// package's publisher) says of itself, and how strongly that ties it to the
// session's scope. The username, code-host and package plugins share these,
// so a profile ties the same way whichever plugin found it.

// Confidence of each tie between a profile and the scope.
const (
	TieDomainHandle = 95 // the platform proved the domain as the handle
	TieURL          = 90 // a URL on a footprint domain
	TieEmail        = 90 // an address at a footprint domain
	TieHost         = 85 // a bare footprint host name
	TiePhone        = 85 // an in-scope phone number
	TieOrgName      = 80 // an in-scope organization's exact name
)

var (
	tagRE    = regexp.MustCompile(`<[^>]*>`)
	spaceRE  = regexp.MustCompile(`\s+`)
	ogMetaRE = regexp.MustCompile(`(?i)<meta[^>]+property="og:(title|description)"[^>]+content="([^"]*)"`)
)

var (
	urlRE   = regexp.MustCompile(`(?i)https?:\\?/\\?/(?:\\/|[^\s"'<>\\()])+`)
	hostRE  = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b`)
	emailRE = regexp.MustCompile(`(?i)\b[a-z0-9._%+-]+@((?:[a-z0-9-]+\.)+[a-z]{2,63})\b`)
)

// ProfileLinks are the URLs in a platform's answer, with JSON's escaped slashes
// undone.
func ProfileLinks(body string) []string {
	var out []string
	for _, m := range urlRE.FindAllString(body, -1) {
		out = append(out, strings.TrimRight(strings.ReplaceAll(m, `\/`, "/"), ".,;:"))
	}
	return out
}

// ProfileTie returns what ties a profile to the scope, the first footprint URL it
// names, and how strongly it ties: a URL on a footprint domain, an address
// at one, a bare footprint host name, then, from what the profile says of
// itself (ProfileParts), an in-scope phone number or the exact name of an
// in-scope organization. A near-match name does not tie: unrelated
// organizations share names, so it stays a lead.
func ProfileTie(sc et.Scope, f Footprint, body string) (by, website string, confidence int) {
	for _, l := range ProfileLinks(body) {
		if d := f.Host(l); d != "" {
			return d, l, TieURL
		}
	}
	for _, m := range emailRE.FindAllStringSubmatch(body, -1) {
		if f.DomainOf(m[1]) != "" {
			return strings.ToLower(m[0]), "", TieEmail
		}
	}
	for _, h := range hostRE.FindAllString(body, -1) {
		if d := f.DomainOf(h); d != "" {
			return d, "", TieHost
		}
	}
	if sc == nil {
		return "", "", 0
	}

	parts := ProfileParts(body)
	for _, part := range semantics.ProfileSummaryParts {
		for _, v := range parts[part] {
			for _, raw := range phoneRE.FindAllString(v, -1) {
				if ph := profilePhone(raw); ph != nil {
					if _, acc := sc.IsAssetInScope(ph, 0); acc > 0 {
						return ph.E164, "", TiePhone
					}
				}
			}
		}
	}
	for _, part := range []string{"organization", "name"} {
		for _, v := range parts[part] {
			if _, acc := sc.IsAssetInScope(&oamorg.Organization{Name: v}, 100); acc >= 100 {
				return v, "", TieOrgName
			}
		}
	}
	return "", "", 0
}

// phoneRE finds phone-number-like text in what a profile says of itself.
var phoneRE = regexp.MustCompile(`\+?\d[\d\s().-]{7,}\d`)

// profilePhone reads a phone number a profile gives: international form
// first, then as a North American number.
func profilePhone(raw string) *oamcon.Phone {
	if ph := PhoneToOAMPhone(raw, "", ""); ph != nil {
		return ph
	}
	return PhoneToOAMPhone(raw, "", "US")
}

// ProfileParts are what a profile says of itself, by part (name,
// organization, location, website, bio): the values its JSON answer gives
// under the profile_fields keys, or its page's og:title and og:description.
// Each part keeps at most two values, as plain text.
func ProfileParts(body string) map[string][]string {
	parts := map[string][]string{}
	put := func(part, value string) {
		value = profileText(value)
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

// profileText makes a profile value plain text: tags dropped, entities decoded,
// space collapsed, and at most 200 characters.
func profileText(s string) string {
	return Truncate(strings.TrimSpace(spaceRE.ReplaceAllString(html.UnescapeString(tagRE.ReplaceAllString(s, " ")),
		" ")), 200)
}

// Truncate shortens s to at most n characters, marking a cut with an
// ellipsis.
func Truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return strings.TrimSpace(string(r[:n])) + "…"
	}
	return s
}

// DefaultAttributionBar is the attribution bar when the configuration sets
// none.
const DefaultAttributionBar = 80

// AttributionBar is the confidence a profile's tie needs before what the
// plugin found is linked to its owner: the confidence the configuration sets
// for the plugin's transformation from the asset type the plugin started
// from (FQDN->Keybase), or for that type's ->ALL. Without one, it is
// DefaultAttributionBar, or transformations.default's confidence when that is
// higher, so the defaults can raise the bar (the strict policy's 101
// attributes nothing) but never lower it.
func AttributionBar(cfg *config.Config, from, plugin string) int {
	if cfg == nil {
		return DefaultAttributionBar
	}
	if c := cfg.SetConfidence(from, plugin); c > 0 {
		return c
	}
	if d := cfg.DefaultTransformations; d != nil && d.Confidence > DefaultAttributionBar {
		return d.Confidence
	}
	return DefaultAttributionBar
}
