// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package cloudranges attributes an IP address to the public cloud or CDN
// provider that operates it, and often the provider's region and service,
// from the ranges the provider itself publishes. The catalog of providers
// and their feeds is data (internal/semantics/cloud_providers.json); this
// package reads a feed's already-fetched bytes into attributed prefixes and
// matches an address against them by longest prefix. It does no network I/O
// and writes nothing: fetching feeds and recording observations are the
// engine's job.
//
// Attribution here is a hosting fact, never ownership: an address falling in
// a provider's published range means the provider operates that network, not
// that the provider owns the customer's assets, and two parties on the same
// provider are not related (ai-design-principles.md, principle 8).
package cloudranges

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/owasp-amass/amass/v6/internal/semantics"
)

// Provider is one cloud or CDN provider from the catalog.
type Provider struct {
	Key          string   `json:"key"`
	Organization string   `json:"organization"`
	RegionLabel  string   `json:"region_label"`
	ServiceLabel string   `json:"service_label"`
	ASNHints     []string `json:"asn_hints"`
	// Names are alias spellings of the provider's stored hosting-organization
	// label (for example "amazon" or "amazon data services" for AWS), used to
	// recognize a host already attributed by registration as this provider.
	Names []string `json:"names"`
	// Domains are the provider-operated CNAME/alias domains a customer name
	// points at when the provider fronts it (for example azurefd.net,
	// cloudfront.net), used to recognize edge/CDN hosting from an alias alone.
	Domains []string `json:"domains"`
	Feeds   []Feed   `json:"feeds"`
	Source  string   `json:"source"`
}

// Feed is one published range list of a provider.
type Feed struct {
	URL        string `json:"url"`
	Format     string `json:"format"`
	HasRegion  bool   `json:"has_region"`
	HasService bool   `json:"has_service"`
	// LinkPattern, when set, means URL is a page that links to the feed
	// file, whose name changes with each release (Microsoft's weekly
	// service tags file): the first link on the page matching the pattern
	// is the file to fetch (FeedLink).
	LinkPattern string `json:"link_pattern,omitempty"`
	// ExcludeServices are services the feed lists that run on another
	// provider's network, so their ranges are that provider's, not this
	// one's (GitHub's hosted Actions runners and Codespaces run in Azure).
	ExcludeServices []string `json:"exclude_services,omitempty"`
}

// FeedLink returns the feed file a page links to: the first URL on the page
// that matches the feed's LinkPattern.
func FeedLink(f Feed, page []byte) (string, error) {
	if f.LinkPattern == "" {
		return f.URL, nil
	}
	re, err := regexp.Compile(f.LinkPattern)
	if err != nil {
		return "", fmt.Errorf("cloudranges: the link pattern of %s: %w", f.URL, err)
	}
	link := re.Find(page)
	if link == nil {
		return "", fmt.Errorf("cloudranges: %s links to no feed file", f.URL)
	}
	return string(link), nil
}

// Prefix is one attributed CIDR read from a feed.
type Prefix struct {
	Prefix  netip.Prefix
	Region  string
	Service string
}

type catalog struct {
	License   string     `json:"_license"`
	About     string     `json:"_about"`
	Providers []Provider `json:"providers"`
}

var loadCatalog = sync.OnceValue(func() []Provider {
	var c catalog
	if err := strictDecode(semantics.File("cloud_providers.json"), &c); err != nil {
		panic("cloud_providers.json: " + err.Error())
	}
	seen := map[string]bool{}
	for _, p := range c.Providers {
		if p.Key == "" || p.Organization == "" || len(p.Feeds) == 0 {
			panic("cloud_providers.json: each provider needs a key, organization and at least one feed")
		}
		if seen[p.Key] {
			panic("cloud_providers.json: duplicate provider key " + p.Key)
		}
		seen[p.Key] = true
		for _, f := range p.Feeds {
			if f.URL == "" || parsers[f.Format] == nil {
				panic("cloud_providers.json: provider " + p.Key + " has a feed with no url or an unknown format " + f.Format)
			}
		}
	}
	return c.Providers
})

// Providers returns the catalog of cloud and CDN providers, loaded once.
func Providers() []Provider { return loadCatalog() }

// ProviderByKey returns the catalog provider with the given key, or false.
func ProviderByKey(key string) (Provider, bool) {
	for _, p := range Providers() {
		if p.Key == key {
			return p, true
		}
	}
	return Provider{}, false
}

// ProviderByName returns the catalog provider whose name aliases match a
// stored hosting-organization label, and false when none do. Matching is
// case-insensitive and token-based: an alias matches when its words appear, in
// order and adjacent, among the label's words, so "amazon" matches
// "amazon.com" and "amazon data services" matches "amazon data services
// northern virginia", while a short alias such as "aws" matches only a whole
// "aws" word, never a fragment of a longer one.
func ProviderByName(label string) (Provider, bool) {
	have := tokens(label)
	if len(have) == 0 {
		return Provider{}, false
	}
	for _, p := range Providers() {
		for _, alias := range p.Names {
			if containsTokens(have, tokens(alias)) {
				return p, true
			}
		}
	}
	return Provider{}, false
}

// ProviderByDomain returns the catalog provider that operates a CNAME/alias
// domain (a provider-run hosting domain such as azurefd.net or cloudfront.net),
// and false when none do. The domain matches a catalog domain exactly or as a
// subdomain of it.
func ProviderByDomain(domain string) (Provider, bool) {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	if domain == "" {
		return Provider{}, false
	}
	for _, p := range Providers() {
		for _, d := range p.Domains {
			d = strings.ToLower(d)
			if domain == d || strings.HasSuffix(domain, "."+d) {
				return p, true
			}
		}
	}
	return Provider{}, false
}

// tokens splits a label into lowercase alphanumeric words.
func tokens(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
}

// containsTokens reports whether want appears, in order and adjacent, in have.
func containsTokens(have, want []string) bool {
	if len(want) == 0 || len(want) > len(have) {
		return false
	}
	for i := 0; i+len(want) <= len(have); i++ {
		ok := true
		for j := range want {
			if have[i+j] != want[j] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// ParseFeed reads a feed's already-fetched bytes into attributed prefixes,
// using the parser named by the feed's Format. Region and service are kept
// only when the feed declares that it carries them.
func ParseFeed(f Feed, data []byte) ([]Prefix, error) {
	parse := parsers[f.Format]
	if parse == nil {
		return nil, fmt.Errorf("cloudranges: unknown feed format %q", f.Format)
	}
	out, err := parse(data)
	if err != nil {
		return nil, fmt.Errorf("cloudranges: %s feed: %w", f.Format, err)
	}
	kept := out[:0]
	for _, p := range out {
		if slices.ContainsFunc(f.ExcludeServices, func(s string) bool { return strings.EqualFold(s, p.Service) }) {
			continue
		}
		if !f.HasRegion {
			p.Region = ""
		}
		if !f.HasService {
			p.Service = ""
		}
		kept = append(kept, p)
	}
	return kept, nil
}

// Match is the attribution of an address to a provider.
type Match struct {
	ProviderKey  string
	Organization string
	Region       string
	Service      string
	Prefix       netip.Prefix
}

// Matcher attributes an address to a provider by the longest published
// prefix that contains it. It is safe for concurrent Match calls once built;
// Add is not concurrent with Match.
type Matcher struct {
	meta map[string]Provider
	v4   lpm
	v6   lpm
}

// NewMatcher returns an empty matcher.
func NewMatcher() *Matcher {
	return &Matcher{meta: map[string]Provider{}, v4: newLPM(), v6: newLPM()}
}

// Add records a provider's prefixes. A later Add for the same address and
// prefix length replaces the earlier entry, so a more specific feed wins by
// length and the last writer wins on an exact tie.
func (m *Matcher) Add(p Provider, prefixes []Prefix) {
	m.meta[p.Key] = p
	for _, pre := range prefixes {
		canon := pre.Prefix.Masked()
		e := entry{provider: p.Key, region: pre.Region, service: pre.Service, prefix: canon}
		if canon.Addr().Is6() {
			m.v6.add(canon, e)
		} else {
			m.v4.add(canon, e)
		}
	}
}

// Match returns the provider operating an address, by the longest published
// prefix that contains it, and false when none does.
func (m *Matcher) Match(addr netip.Addr) (Match, bool) {
	addr = addr.Unmap()
	table := &m.v4
	if addr.Is6() {
		table = &m.v6
	}

	e, ok := table.lookup(addr)
	if !ok {
		return Match{}, false
	}
	p := m.meta[e.provider]
	return Match{ProviderKey: e.provider, Organization: p.Organization, Region: e.region,
		Service: e.service, Prefix: e.prefix}, true
}

type entry struct {
	provider string
	region   string
	service  string
	prefix   netip.Prefix
}

// lpm is a longest-prefix-match table: prefixes grouped by length, so a
// lookup probes each present length from the most specific down.
type lpm struct {
	byLen   map[int]map[netip.Prefix]entry
	lengths []int // present prefix lengths, descending
}

func newLPM() lpm { return lpm{byLen: map[int]map[netip.Prefix]entry{}} }

func (t *lpm) add(canon netip.Prefix, e entry) {
	bits := canon.Bits()
	m, ok := t.byLen[bits]
	if !ok {
		m = map[netip.Prefix]entry{}
		t.byLen[bits] = m
		t.lengths = append(t.lengths, bits)
		sort.Sort(sort.Reverse(sort.IntSlice(t.lengths)))
	}
	m[canon] = e
}

func (t *lpm) lookup(addr netip.Addr) (entry, bool) {
	for _, bits := range t.lengths {
		p, err := addr.Prefix(bits)
		if err != nil {
			continue
		}
		if e, ok := t.byLen[bits][p]; ok {
			return e, true
		}
	}
	return entry{}, false
}
