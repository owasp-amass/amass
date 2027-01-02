// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"mime"
	"regexp"
	"slices"
	"strings"
	"sync"
)

//go:embed crawler.json
var crawlerJSON []byte

// LoginFormProperty on a page's URL holds the action of a form on the page
// that asks for a password.
const LoginFormProperty = "login_form"

// FormProperty on a page's URL holds a form on the page as its method and
// action ("POST https://www.example.com/search"), one property for each
// form, so a lens can tell a form that posts to another site, or over plain
// HTTP, from the page's own.
const FormProperty = "form"

// UnpinnedScriptProperty on a page's URL holds the URL of a script the page
// loads from another registered domain without a Subresource Integrity hash
// (its script tag has no integrity attribute), without its query: code
// another party serves and can change without the page noticing.
const UnpinnedScriptProperty = "unpinned_script"

// SameSiteProperty on a crawled home page's URL holds the home page URL of
// the host crawled earlier whose home page had the same body: a catch-all
// virtual host serving that host's site, which is read no further.
const SameSiteProperty = "same_site_as"

// PageTitleProperty on a crawled page's File holds the page's title, as
// written.
const PageTitleProperty = "title"

// GeneratorProperty on a crawled page's URL holds what the page names as the
// software that generated it (meta name=generator), as written.
const GeneratorProperty = "generator"

// LibraryProperty on a crawled page's URL holds a client-side library the
// page was running when a browser read it, as the library reported itself
// in the running page: its key and its version ("jquery 3.6.0"). A page has
// one for each library found; LibraryValue writes the value and
// ParseLibrary reads it.
const LibraryProperty = "library"

var (
	libraryKey     = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,39}$`)
	libraryVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,3}([.+_-][0-9A-Za-z.+_-]*)?$`)
)

// LibraryValue returns the LibraryProperty value of a library's key (lower
// case, as product_fingerprints.json names it) and the version it reported,
// and false when either is not what a key or a version looks like.
func LibraryValue(key, version string) (string, bool) {
	key, version = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(version)
	if !libraryKey.MatchString(key) || len(version) > 40 || !libraryVersion.MatchString(version) {
		return "", false
	}
	return key + " " + version, true
}

// ParseLibrary returns the key and the version of a LibraryProperty value,
// and false for a value LibraryValue did not write.
func ParseLibrary(value string) (key, version string, ok bool) {
	key, version, ok = strings.Cut(value, " ")
	if v, valid := LibraryValue(key, version); !ok || !valid || v != value {
		return "", "", false
	}
	return key, version, true
}

// ScreenshotProperty on a crawled page's URL holds the name of the image a
// browser took of the page: a file in the folder the crawler that took it
// writes its screenshots to (options.crowler.images). ScreenshotFile says
// whether a value is such a name.
const ScreenshotProperty = "screenshot"

var screenshotFile = regexp.MustCompile(`^s[0-9]{1,20}-[0-9a-f]{64}\.png$`)

// ScreenshotFile reports whether name is a screenshot's file name as the
// CROWler writes one: the Source's number, a hash of the page's address and
// .png, and so no path. Nothing else is stored as one or read from the
// folder.
func ScreenshotFile(name string) bool {
	return screenshotFile.MatchString(name)
}

// CanonicalProperty on a crawled page's URL holds the URL the page declares
// its own (link rel=canonical, or else og:url), when that is another URL.
const CanonicalProperty = "canonical_url"

// CrawlerRules are the built-in web crawler's limits. Loaded from
// crawler.json; see that file's _about.
type CrawlerRules struct {
	License    string `json:"_license"`
	About      string `json:"_about"`
	MaxPages   int    `json:"max_pages"`
	MaxDepth   int    `json:"max_depth"`
	MaxSeconds int    `json:"max_seconds"`
	MaxBytes   int64  `json:"max_bytes"`
	MaxLinks   int    `json:"max_links"`
	// MaxPageLinks is how many of a page's links and scripts are read, all
	// followed on the origin; MaxLinks of them are stored.
	MaxPageLinks int `json:"max_page_links"`
	// MaxFollowedHosts is how many hosts in scope a crawl found linked are
	// crawled after it, one hop only.
	MaxFollowedHosts int `json:"max_followed_hosts"`
	// MaxSitemapSeeds is how many of the pages the origin's stored sitemaps
	// list are added to the crawl's seeds.
	MaxSitemapSeeds int `json:"max_sitemap_seeds"`
	// RobotsRedirects is how many redirects from a robots.txt are followed.
	RobotsRedirects int `json:"robots_redirects"`
	// MaxTitle and MaxURL are the bytes of a title that are stored and the
	// longest URL that is fetched or stored; a stored response keeps at most
	// MaxHeaders headers, MaxHeaderValues values of each and MaxHeaderValue
	// bytes of each value.
	MaxTitle        int `json:"max_title"`
	MaxURL          int `json:"max_url"`
	MaxHeaders      int `json:"max_headers"`
	MaxHeaderValues int `json:"max_header_values"`
	MaxHeaderValue  int `json:"max_header_value"`
	// MaxContacts is how many email addresses, and how many phone numbers,
	// one page's File is linked to.
	MaxContacts int `json:"max_contacts"`
	// SameSiteMinLinks is how many distinct link targets a host's first
	// page needs before its title and link targets alone can show it to be
	// the same page as another host's.
	SameSiteMinLinks int `json:"same_site_min_links"`
	// ScriptType is the media type of the Files a page's scripts are
	// stored as.
	ScriptType string   `json:"script_type"`
	PageTypes  []string `json:"page_types"`
	// MaxCallReads is how many of the addresses a site's pages called for
	// data the crawler asks itself, MaxScriptReads how many of the scripts
	// its pages load, and CallTypes the media types of the answers it reads
	// for what they disclose. 0 asks none of the kind.
	MaxCallReads   int      `json:"max_call_reads"`
	MaxScriptReads int      `json:"max_script_reads"`
	CallTypes      []string `json:"call_types"`
	// VolatileHeaders are the response headers, in lower case, left out of
	// a stored response because their values change with every answer.
	VolatileHeaders []string `json:"volatile_headers"`
	// ChallengeHeaders are the response headers, in lower case, and the
	// values of each, in lower case, by which a site's protection marks an
	// answer as a challenge it sent in place of the page asked for.
	ChallengeHeaders map[string][]string `json:"challenge_headers"`
	Sources          []string            `json:"sources"`
}

// Challenged reports whether an answer's headers mark it as a challenge that
// a site's protection sent in place of the page asked for
// (ChallengeHeaders). Such an answer is not the page.
func (r CrawlerRules) Challenged(headers map[string][]string) bool {
	for name, values := range headers {
		marks := r.ChallengeHeaders[strings.ToLower(name)]
		for _, v := range values {
			if slices.Contains(marks, strings.ToLower(strings.TrimSpace(v))) {
				return true
			}
		}
	}
	return false
}

// VolatileHeaderSet returns VolatileHeaders as a set.
func (r CrawlerRules) VolatileHeaderSet() map[string]bool {
	out := make(map[string]bool, len(r.VolatileHeaders))
	for _, h := range r.VolatileHeaders {
		out[h] = true
	}
	return out
}

// ReadsPage reports whether an answer's Content-Type is a page the crawler
// reads for links.
func (r CrawlerRules) ReadsPage(contentType string) bool {
	return slices.Contains(r.PageTypes, MediaType(contentType))
}

// ReadsCall reports whether an answer's Content-Type is one the crawler
// reads when it asks an address a page called for data.
func (r CrawlerRules) ReadsCall(contentType string) bool {
	return slices.Contains(r.CallTypes, MediaType(contentType))
}

// MediaType returns a Content-Type's media type in lower case, without its
// parameters, or "".
func MediaType(contentType string) string {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mt, _, _ = strings.Cut(contentType, ";")
	}
	return strings.ToLower(strings.TrimSpace(mt))
}

var loadCrawlerRules = sync.OnceValue(func() CrawlerRules {
	var r CrawlerRules
	dec := json.NewDecoder(bytes.NewReader(crawlerJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		panic("crawler.json: " + err.Error())
	}
	if r.MaxPages <= 0 || r.MaxDepth <= 0 || r.MaxSeconds <= 0 || r.MaxBytes <= 0 || r.MaxLinks <= 0 ||
		r.MaxPageLinks < r.MaxLinks || r.MaxFollowedHosts < 0 || r.MaxSitemapSeeds < 0 || r.RobotsRedirects < 0 || r.ScriptType == "" || len(r.PageTypes) == 0 || len(r.Sources) == 0 {
		panic("crawler.json: positive limits (max_page_links at least max_links), page_types and sources are required")
	}
	if r.MaxTitle <= 0 || r.MaxURL <= 0 || r.MaxHeaders <= 0 || r.MaxHeaderValues <= 0 || r.MaxHeaderValue <= 0 ||
		r.MaxContacts <= 0 || r.SameSiteMinLinks <= 0 {
		panic("crawler.json: max_title, max_url, max_headers, max_header_values, max_header_value, " +
			"max_contacts and same_site_min_links are positive")
	}
	if r.MaxCallReads < 0 || r.MaxScriptReads < 0 || (r.MaxCallReads+r.MaxScriptReads > 0 && len(r.CallTypes) == 0) {
		panic("crawler.json: max_call_reads and max_script_reads are not negative, and call_types are given " +
			"when either asks any")
	}
	for _, h := range r.VolatileHeaders {
		if h == "" || h != strings.ToLower(h) {
			panic("crawler.json: volatile_headers are lower-case header names")
		}
	}
	for h, marks := range r.ChallengeHeaders {
		if h == "" || h != strings.ToLower(h) || len(marks) == 0 || slices.ContainsFunc(marks, func(m string) bool {
			return m == "" || m != strings.ToLower(m)
		}) {
			panic("crawler.json: challenge_headers are lower-case header names, each with lower-case values")
		}
	}
	return r
})

// Crawler returns the built-in web crawler's limits.
func Crawler() CrawlerRules { return loadCrawlerRules() }
