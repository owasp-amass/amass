// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
)

//go:embed account_platforms.json
var accountPlatformsJSON []byte

// AccountPlatform is a public platform whose profile URLs name an account
// (a code host, a social network). Loaded from account_platforms.json; see
// that file's _about.
type AccountPlatform struct {
	Platform       string   `json:"platform"`
	AccountType    string   `json:"account_type"`
	Hosts          []string `json:"hosts"`
	HandlePatterns []string `json:"handle_patterns"`
	Reserved       []string `json:"reserved"`
	Source         string   `json:"source"`
	// Check, when set, says how to ask the platform whether a handle has a
	// profile there without signing in (see account_checks.go).
	Check    *AccountCheck `json:"check,omitempty"`
	patterns []*regexp.Regexp
	reserved map[string]bool
}

type accountPlatformCatalog struct {
	License   string            `json:"_license"`
	About     string            `json:"_about"`
	Platforms []AccountPlatform `json:"platforms"`
	// GenericHandles are never asked about; MaxPersonSeeds bounds the
	// people's handles asked in a session.
	GenericHandles []string `json:"generic_handles"`
	MaxPersonSeeds int      `json:"max_person_seeds"`
	// MaxRelevanceQuestions bounds the leads the main model is asked to
	// judge in a session.
	MaxRelevanceQuestions int `json:"max_relevance_questions"`
	// ProfileFields are the JSON keys, by part of a profile summary, whose
	// values a profile summary keeps; MaxProfileSummary bounds it.
	ProfileFields     map[string][]string `json:"profile_fields"`
	MaxProfileSummary int                 `json:"max_profile_summary"`
	// SummaryIgnoredHosts are hosts whose links a profile summary leaves out:
	// markup namespaces, image hosts and page scripts.
	SummaryIgnoredHosts []string `json:"summary_ignored_hosts"`
}

var loadAccountPlatforms = sync.OnceValue(func() []AccountPlatform { return loadAccountCatalog().Platforms })

var loadAccountCatalog = sync.OnceValue(func() accountPlatformCatalog {
	var c accountPlatformCatalog
	dec := json.NewDecoder(bytes.NewReader(accountPlatformsJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		panic("account_platforms.json: " + err.Error())
	}

	byHost, checkIDs := map[string]bool{}, map[string]bool{}
	for i := range c.Platforms {
		p := &c.Platforms[i]
		if p.Platform == "" || p.AccountType == "" || len(p.Hosts) == 0 || len(p.HandlePatterns) == 0 ||
			!strings.HasPrefix(p.Source, "https://") {
			panic("account_platforms.json: " + p.Platform +
				" needs a platform, account_type, at least one host and handle pattern, and a documentation source")
		}
		for _, h := range p.Hosts {
			if byHost[h] {
				panic("account_platforms.json: host " + h + " is claimed by more than one platform")
			}
			byHost[h] = true
		}
		for _, pat := range p.HandlePatterns {
			re := regexp.MustCompile(pat)
			if re.NumSubexp() < 1 {
				panic("account_platforms.json: " + p.Platform + " handle pattern must capture the handle: " + pat)
			}
			p.patterns = append(p.patterns, re)
		}
		p.reserved = map[string]bool{}
		for _, name := range p.Reserved {
			p.reserved[strings.ToLower(name)] = true
		}
		if p.Check != nil {
			if err := p.Check.compile(checkIDs); err != nil {
				panic("account_platforms.json: " + p.Platform + " check: " + err.Error())
			}
		}
	}
	if c.MaxPersonSeeds <= 0 || c.MaxProfileSummary <= 0 || c.MaxRelevanceQuestions <= 0 ||
		len(c.ProfileFields) == 0 {
		panic("account_platforms.json: max_person_seeds, max_relevance_questions, max_profile_summary and " +
			"profile_fields are required")
	}
	for part := range c.ProfileFields {
		if !slices.Contains(ProfileSummaryParts, part) {
			panic("account_platforms.json: profile_fields has an unknown part " + part)
		}
	}
	return c
})

// AccountPlatforms returns the account platform catalog.
func AccountPlatforms() []AccountPlatform { return loadAccountPlatforms() }

// AccountPlatformHost reports whether a host is one of the platforms' own,
// where many unrelated accounts live.
func AccountPlatformHost(host string) bool {
	ps := loadAccountPlatforms()
	for i := range ps {
		if ps[i].OwnsHost(host) {
			return true
		}
	}
	return false
}

// IDPrefix is the first part of the unique ID (<prefix>:<handle>) of the
// platform's stored accounts: its check's id, or the first label of its first
// host (x, linkedin).
func (p *AccountPlatform) IDPrefix() string {
	if p.Check != nil {
		return p.Check.ID
	}
	prefix, _, _ := strings.Cut(p.Hosts[0], ".")
	return strings.ToLower(prefix)
}

// AccountPlatformByIDPrefix returns the platform whose stored accounts' unique
// IDs start with prefix.
func AccountPlatformByIDPrefix(prefix string) (AccountPlatform, bool) {
	ps := loadAccountPlatforms()
	for i := range ps {
		if ps[i].IDPrefix() == strings.ToLower(prefix) {
			return ps[i], true
		}
	}
	return AccountPlatform{}, false
}

// OwnsHost reports whether a host is the platform's, or under one of its
// hosts.
func (p *AccountPlatform) OwnsHost(host string) bool { return hostUnder(host, p.Hosts) }

// Patterns returns the compiled handle patterns, in order.
func (p *AccountPlatform) Patterns() []*regexp.Regexp { return p.patterns }

// IsReserved reports whether a first path segment is a site page rather than
// an account.
func (p *AccountPlatform) IsReserved(segment string) bool {
	return p.reserved[strings.ToLower(segment)]
}

// AccountHandle recognizes a platform account in a URL: its host names the
// platform and its path yields the handle. It returns false when no platform
// matches or the path is a site page rather than an account.
func AccountHandle(raw string) (AccountPlatform, string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return AccountPlatform{}, "", false
	}
	host := strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")

	ps := loadAccountPlatforms()
	for i := range ps {
		p := &ps[i]
		if !p.OwnsHost(host) {
			continue
		}
		for _, re := range p.Patterns() {
			if m := re.FindStringSubmatch(u.Path); m != nil && m[1] != "" && !p.IsReserved(m[1]) {
				return *p, m[1], true
			}
		}
	}
	return AccountPlatform{}, "", false
}
