// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package crawl crawls the web sites of what an enumeration finds: the pages
// of a live web host in scope, from its home page along the links its pages
// give, within limits and the host's robots.txt. Each page is stored as a
// File linked from its URL, with the URLs it links to (File --contains-->
// URL). Crawler is what every crawling backend implements; the built-in one
// needs nothing but Go, so every Amass installation can crawl.
package crawl

import (
	"context"
	"net/url"
	"time"
)

// Request is one host's crawl.
type Request struct {
	// Seeds are the URLs the crawl starts from.
	Seeds []string
	// Fresh, when set, reports the stored links of a page read within its
	// TTL, which is then walked through its stored links instead of fetched.
	Fresh func(ctx context.Context, u string) ([]string, bool)
	// Follow reports whether a URL may be fetched: on the crawled origin and
	// allowed by its robots.txt.
	Follow func(u *url.URL) bool
	// MaxPages, MaxDepth and MaxBytes bound the pages fetched or walked, how
	// many links away from a seed they may be and how much of each answer is
	// read.
	MaxPages int
	MaxDepth int
	MaxBytes int64
	// Deadline ends the crawl, with what it read so far.
	Deadline time.Time
}

// Form is a form a page holds.
type Form struct {
	Action   string
	Method   string
	Password bool // it asks for a password
}

// Page is one page a crawl fetched.
type Page struct {
	URL         string
	Status      int
	ContentType string
	Size        int64
	Depth       int
	Title       string
	// Links are the absolute URLs the page links to, scripts excepted, each
	// once; Scripts the scripts it loads.
	Links   []string
	Scripts []string
	// Unpinned are the scripts of Scripts whose tag has no integrity
	// attribute (Subresource Integrity).
	Unpinned []string
	Forms    []Form
	// Emails and Phones are the addresses and numbers of the page's mailto:
	// and tel: links, as written, each once.
	Emails []string
	Phones []string
	// Generator is what the page names as the software that generated it
	// (meta name=generator), with its whitespace collapsed, or "".
	Generator string
	// Canonical is the URL the page declares its own (link rel=canonical,
	// or else its og:url), resolved, or "".
	Canonical string
	// Libraries are the client-side libraries the page was found running,
	// each as its LibraryProperty value. Only a crawler that runs the page
	// in a browser gives any.
	Libraries []string
	// Headers are the response's headers as received; Body the answer read
	// (at most the request's MaxBytes), for the caller to fingerprint and
	// not keep.
	Headers map[string][]string
	Body    []byte
}

// Crawler crawls a host, calling out with each page it fetched, in the order
// fetched. An error from out ends the crawl and is returned.
type Crawler interface {
	Name() string
	Crawl(ctx context.Context, req Request, out func(Page) error) error
}
