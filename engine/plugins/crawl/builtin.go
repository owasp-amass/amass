// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"context"
	"net/url"
	"time"
)

// Response is a fetched answer: at most the crawl's MaxBytes of its body,
// Truncated when there was more.
type Response struct {
	Status      int
	ContentType string
	Location    string
	Header      map[string][]string
	Body        []byte
	Truncated   bool
}

// Fetcher GETs one URL without following a redirect.
type Fetcher func(ctx context.Context, u string, maxBytes int64) (*Response, error)

// builtin is the built-in crawler: breadth first along the links of the
// pages it reads, one page at a time.
type builtin struct {
	fetch    Fetcher
	reads    func(contentType string) bool // a page read for links
	skips    func(path string) bool        // a static file, not fetched
	maxLinks int
	maxURL   int // the longest URL fetched, in bytes; zero sets no limit
}

func (b *builtin) Name() string { return "Crawler" }

func (b *builtin) Crawl(ctx context.Context, req Request, out func(Page) error) error {
	type item struct {
		u     string
		depth int
	}
	var queue []item
	seen := map[string]bool{}
	add := func(raw string, depth int) {
		if b.maxURL > 0 && len(raw) > b.maxURL {
			return
		}
		u, err := url.Parse(raw)
		if err != nil {
			return
		}
		n := normalize(u)
		if n == "" || seen[n] {
			return
		}
		seen[n] = true
		nu, err := url.Parse(n)
		if err != nil {
			return
		}
		// a plain-HTTP link to the origin's host is read over HTTPS, as a
		// browser upgrading it would: sites often write absolute http://
		// links that redirect to the HTTPS page
		if nu.Scheme == "http" && nu.Port() == "" {
			up := *nu
			up.Scheme = "https"
			if hs := up.String(); !seen[hs] && req.Follow(&up) {
				seen[hs] = true
				n, nu = hs, &up
			}
		}
		if req.Follow(nu) && !b.skips(nu.Path) {
			queue = append(queue, item{u: n, depth: depth})
		}
	}
	for _, s := range req.Seeds {
		add(s, 0)
	}

	for pages := 0; len(queue) > 0 && pages < req.MaxPages; pages++ {
		if ctx.Err() != nil || (!req.Deadline.IsZero() && time.Now().After(req.Deadline)) {
			break
		}
		it := queue[0]
		queue = queue[1:]

		// a page read within its TTL is walked through its stored links
		if req.Fresh != nil {
			if links, ok := req.Fresh(ctx, it.u); ok {
				if it.depth < req.MaxDepth {
					for _, l := range links {
						add(l, it.depth+1)
					}
				}
				continue
			}
		}

		resp, err := b.fetch(ctx, it.u, req.MaxBytes)
		if err != nil {
			continue
		}
		p := Page{URL: it.u, Status: resp.Status, ContentType: resp.ContentType, Size: int64(len(resp.Body)),
			Depth: it.depth, Headers: resp.Header}
		if resp.Status >= 300 && resp.Status < 400 {
			// a redirect is followed as a link
			if base, err := url.Parse(it.u); err == nil {
				if loc := resolve(base, resp.Location); loc != "" {
					p.Links = []string{loc}
				}
			}
		} else if resp.Status == 200 && !resp.Truncated && b.reads(resp.ContentType) {
			parsePage(it.u, resp.Body, b.maxLinks, &p)
			p.Body = resp.Body
		}
		if err := out(p); err != nil {
			return err
		}

		if it.depth < req.MaxDepth {
			for _, l := range p.Links {
				add(l, it.depth+1)
			}
		}
	}
	return ctx.Err()
}
