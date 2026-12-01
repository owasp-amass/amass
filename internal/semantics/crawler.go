// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"mime"
	"slices"
	"strings"
	"sync"
)

//go:embed crawler.json
var crawlerJSON []byte

// LoginFormProperty on a page's URL holds the action of a form on the page
// that asks for a password.
const LoginFormProperty = "login_form"

// CrawlerRules are the built-in web crawler's limits. Loaded from
// crawler.json; see that file's _about.
type CrawlerRules struct {
	License    string   `json:"_license"`
	About      string   `json:"_about"`
	MaxPages   int      `json:"max_pages"`
	MaxDepth   int      `json:"max_depth"`
	MaxSeconds int      `json:"max_seconds"`
	MaxBytes   int64    `json:"max_bytes"`
	MaxLinks   int      `json:"max_links"`
	PageTypes  []string `json:"page_types"`
	// VolatileHeaders are the response headers, in lower case, left out of
	// a stored response because their values change with every answer.
	VolatileHeaders []string `json:"volatile_headers"`
	Sources         []string `json:"sources"`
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
		len(r.PageTypes) == 0 || len(r.Sources) == 0 {
		panic("crawler.json: positive limits, page_types and sources are required")
	}
	for _, h := range r.VolatileHeaders {
		if h == "" || h != strings.ToLower(h) {
			panic("crawler.json: volatile_headers are lower-case header names")
		}
	}
	return r
})

// Crawler returns the built-in web crawler's limits.
func Crawler() CrawlerRules { return loadCrawlerRules() }
