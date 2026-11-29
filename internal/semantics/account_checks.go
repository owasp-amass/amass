// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Seed kinds an AccountCheck can be limited to.
const (
	SeedOrganization = "organization"
	SeedPerson       = "person"
)

// PlatformProfileKind is the account type of a platform profile when a check
// names none (open-asset-model account.PlatformProfile).
const PlatformProfileKind = "platform_profile"

// AccountCheck says how to ask a platform, without signing in, whether a
// handle has a profile there. Loaded from account_platforms.json; see that
// file's _about.
type AccountCheck struct {
	Plugin            string   `json:"plugin"`
	ID                string   `json:"id"`
	URL               string   `json:"url"`
	Profile           string   `json:"profile"`
	Handle            string   `json:"handle"`
	HandleDomain      string   `json:"handle_domain,omitempty"`
	DomainHandles     bool     `json:"domain_handles,omitempty"`
	Status            int      `json:"status"`
	JSON              string   `json:"json,omitempty"`
	Contains          string   `json:"contains,omitempty"`
	Missing           []int    `json:"missing"`
	Kind              string   `json:"kind,omitempty"`
	OrgWhen           string   `json:"org_when,omitempty"`
	OrgKind           string   `json:"org_kind,omitempty"`
	Seeds             []string `json:"seeds,omitempty"`
	Budget            string   `json:"budget,omitempty"`
	RequestsPerMinute int      `json:"requests_per_minute"`
	Source            string   `json:"source"`
	handle            *regexp.Regexp
}

// Answer is what a platform's answer to a check means.
type Answer int

const (
	// Unknown is an answer that says neither (a rate limit, an outage): it
	// stores nothing.
	Unknown Answer = iota
	Found
	Missing
)

func (c *AccountCheck) compile(ids map[string]bool) error {
	switch {
	case c.Plugin == "" || strings.ContainsAny(c.Plugin, " \t") || ids["plugin:"+strings.ToLower(c.Plugin)]:
		return errors.New("needs a plugin name, without spaces, that no other check uses")
	case c.ID == "" || ids[c.ID]:
		return errors.New("needs an id no other check uses")
	case !strings.HasPrefix(c.URL, "https://") || !strings.Contains(c.URL, "{handle}"):
		return errors.New("url must be https and contain {handle}")
	case !strings.HasPrefix(c.Profile, "https://") || !strings.Contains(c.Profile, "{handle}"):
		return errors.New("profile must be https and contain {handle}")
	case c.Status == 0 || len(c.Missing) == 0:
		return errors.New("needs the status that means found and the answers that mean missing")
	case c.JSON != "" && c.Contains != "":
		return errors.New("json and contains are alternatives")
	case (c.OrgWhen == "") != (c.OrgKind == ""):
		return errors.New("org_when and org_kind go together")
	case c.OrgWhen != "" && !strings.Contains(c.OrgWhen, "="):
		return errors.New("org_when is field=value")
	case c.Budget != "" && c.Budget != "github":
		return fmt.Errorf("unknown budget %q", c.Budget)
	case c.RequestsPerMinute <= 0 || !strings.HasPrefix(c.Source, "https://"):
		return errors.New("needs a positive requests_per_minute and a documentation source")
	}
	for _, s := range c.Seeds {
		if s != SeedOrganization && s != SeedPerson {
			return fmt.Errorf("unknown seed kind %q", s)
		}
	}
	re, err := regexp.Compile(c.Handle)
	if err != nil || c.Handle == "" {
		return errors.New("needs a valid handle expression")
	}
	c.handle = re
	ids[c.ID] = true
	ids["plugin:"+strings.ToLower(c.Plugin)] = true
	return nil
}

// Asks reports whether the check asks about handles of a seed kind.
func (c *AccountCheck) Asks(kind string) bool {
	if len(c.Seeds) == 0 {
		return true
	}
	for _, s := range c.Seeds {
		if s == kind {
			return true
		}
	}
	return false
}

// PlatformHandle is the handle to ask the platform about for a seed handle:
// the seed with handle_domain appended, or "" when the seed cannot be a
// handle there.
func (c *AccountCheck) PlatformHandle(seed string) string {
	seed = strings.ToLower(strings.TrimSpace(seed))
	if seed == "" || GenericHandle(seed) || !c.handle.MatchString(seed) {
		return ""
	}
	if c.HandleDomain != "" {
		return seed + "." + c.HandleDomain
	}
	return seed
}

// URLFor and ProfileFor fill in the check's address and the profile page for
// a platform handle.
func (c *AccountCheck) URLFor(handle string) string {
	return strings.ReplaceAll(c.URL, "{handle}", handle)
}

func (c *AccountCheck) ProfileFor(handle string) string {
	return strings.ReplaceAll(c.Profile, "{handle}", handle)
}

// Judge reads a platform's answer to the check. kind is the account type of
// the profile found.
func (c *AccountCheck) Judge(status int, body string) (Answer, string) {
	for _, m := range c.Missing {
		if status == m {
			return Missing, ""
		}
	}
	if status != c.Status {
		return Unknown, ""
	}

	kind := c.Kind
	if kind == "" {
		kind = PlatformProfileKind
	}
	switch {
	case c.Contains != "":
		if !strings.Contains(body, c.Contains) {
			return Missing, ""
		}
	case c.JSON != "" || c.OrgWhen != "":
		var v any
		if json.Unmarshal([]byte(body), &v) != nil {
			return Unknown, ""
		}
		if c.JSON != "" && jsonText(v, c.JSON) == "" {
			return Missing, ""
		}
		if field, want, ok := strings.Cut(c.OrgWhen, "="); ok && strings.EqualFold(jsonText(v, field), want) {
			kind = c.OrgKind
		}
	}
	return Found, kind
}

// jsonText is the text at a dotted path into a JSON value (numbers index
// arrays), or "" when the path leads nowhere or to null.
func jsonText(v any, path string) string {
	for _, part := range strings.Split(path, ".") {
		switch t := v.(type) {
		case map[string]any:
			v = t[part]
		case []any:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= len(t) {
				return ""
			}
			v = t[i]
		default:
			return ""
		}
	}
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		return "set"
	}
}

// GenericHandle reports whether a handle is too generic to ask about
// (admin, info, support…), or a role word (name_kinds.json role_words).
func GenericHandle(handle string) bool {
	h := strings.ToLower(handle)
	for _, g := range loadAccountCatalog().GenericHandles {
		if h == g {
			return true
		}
	}
	return RoleWord(h)
}

// MaxPersonSeeds bounds the people's handles asked about in a session.
func MaxPersonSeeds() int { return loadAccountCatalog().MaxPersonSeeds }

// MaxRelevanceQuestions bounds the username leads the main model is asked to
// judge in a session.
func MaxRelevanceQuestions() int { return loadAccountCatalog().MaxRelevanceQuestions }

// ProfileSummaryParts are the parts of a profile summary in the order they
// are written, and ProfileFieldPart the part a JSON key's value fills ("" for
// none).
var ProfileSummaryParts = []string{"name", "organization", "location", "website", "bio"}

func ProfileFieldPart(key string) string {
	for part, keys := range loadAccountCatalog().ProfileFields {
		for _, k := range keys {
			if k == key {
				return part
			}
		}
	}
	return ""
}

// SummaryIgnoredHost reports whether a profile summary leaves out links to a
// host (summary_ignored_hosts).
func SummaryIgnoredHost(host string) bool {
	return hostUnder(host, loadAccountCatalog().SummaryIgnoredHosts)
}

// MaxProfileSummary bounds a stored profile summary, in characters.
func MaxProfileSummary() int { return loadAccountCatalog().MaxProfileSummary }

// CheckedPlatforms returns the platforms that can be asked about a handle.
func CheckedPlatforms() []AccountPlatform {
	var out []AccountPlatform
	for _, p := range loadAccountPlatforms() {
		if p.Check != nil {
			out = append(out, p)
		}
	}
	return out
}
