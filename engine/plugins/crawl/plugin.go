// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	oam "github.com/owasp-amass/open-asset-model"
)

// plugin crawls each live web host in scope in active mode, from the
// default HTTPS origin (semantics crawler.json). A Service->Crawler
// transformation with active: false turns it off.
type plugin struct {
	name     string
	log      *slog.Logger
	source   *et.Source
	rules    semantics.CrawlerRules
	volatile map[string]bool // response headers not stored, in lower case
}

// NewCrawler returns the web crawler plugin.
func NewCrawler() et.Plugin {
	return &plugin{name: "Crawler", source: &et.Source{Name: "Crawler", Confidence: 90}}
}

func (c *plugin) Name() string { return c.name }

func (c *plugin) Start(r et.Registry) error {
	c.log = r.Log().WithGroup("plugin").With("name", c.name)
	c.rules = semantics.Crawler()
	c.volatile = c.rules.VolatileHeaderSet()

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       c,
		Name:         c.name + "-Handler",
		Position:     46,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.File), string(oam.URL), string(oam.FQDN)},
		EventType:    oam.Service,
		Callback:     c.check,
	}); err != nil {
		return err
	}

	c.log.Info("Plugin started")
	return nil
}

func (c *plugin) Stop() { c.log.Info("Plugin stopped") }

func (c *plugin) check(e *et.Event) error {
	host, err := support.WebHostToProbe(e, oam.File, c.source, c.name)
	if err != nil || host == "" {
		return err
	}

	budget := time.Duration(c.rules.MaxSeconds) * time.Second
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), budget+time.Minute)
	defer cancel()

	origin := "https://" + host
	fetch := c.fetcher(e, host)
	robots := c.robots(ctx, fetch, origin)
	follow := func(u *url.URL) bool {
		return u.Scheme == "https" && u.Host == host && robots.allows(u.RequestURI())
	}

	s := newStore(e, c, host)
	var crawler Crawler = &builtin{fetch: fetch, reads: c.rules.ReadsPage, skips: skips, maxLinks: c.rules.MaxLinks}
	err = crawler.Crawl(ctx, Request{
		Seeds:    []string{origin + "/"},
		Follow:   follow,
		MaxPages: c.rules.MaxPages,
		MaxDepth: c.rules.MaxDepth,
		MaxBytes: c.rules.MaxBytes,
		Deadline: time.Now().Add(budget),
	}, func(p Page) error { s.page(ctx, p); return nil })
	s.dispatch()
	if err == nil {
		e.Session.Log().Info("site crawled", "host", host, "pages", s.pages, "links", s.links,
			slog.Group("plugin", "name", c.name, "handler", c.name+"-Handler"))
	}
	return nil
}

// skips reports whether a path is not fetched as a page: a static file (the
// web files' sitemaps skip_extensions) or a document, which the document
// collector reads.
func skips(p string) bool {
	if semantics.WebFilesCatalog().Sitemaps.SkipsPage(p) {
		return true
	}
	_, doc := semantics.Documents().DocumentFor(p)
	return doc
}

// robots reads the origin's robots.txt: its rules for every crawler, none
// when it answers 4xx, and nothing allowed when it cannot be read.
func (c *plugin) robots(ctx context.Context, fetch Fetcher, origin string) robotsRules {
	resp, err := fetch(ctx, origin+"/robots.txt", c.rules.MaxBytes)
	switch {
	case err != nil:
		return disallowAll
	case resp.Status == http.StatusOK:
		return parseRobotsRules(string(resp.Body))
	case resp.Status >= 400 && resp.Status < 500:
		return robotsRules{}
	}
	return disallowAll
}

// fetcher GETs URLs on host with the session's probe client, paced like the
// other probes to the host, without following redirects.
func (c *plugin) fetcher(e *et.Event, host string) Fetcher {
	client := *e.Session.Clients().Probe
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	return func(ctx context.Context, u string, maxBytes int64) (*Response, error) {
		if err := support.PaceProbe(e, host); err != nil {
			return nil, err
		}
		e.Session.NetSem().Acquire()
		defer e.Session.NetSem().Release()

		rctx, cancel := context.WithTimeout(ctx, amassnet.ActiveTimeout(ctx, 15*time.Second))
		defer cancel()
		req, err := http.NewRequestWithContext(rctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", amasshttp.UserAgent)
		req.Header.Set("Accept", amasshttp.Accept)
		req.Header.Set("Accept-Language", amasshttp.AcceptLang)

		start := time.Now()
		resp, err := client.Do(req)
		support.RecordProbe(e, host, err, time.Since(start))
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()

		body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		if err != nil {
			return nil, err
		}
		r := &Response{Status: resp.StatusCode, ContentType: resp.Header.Get("Content-Type"),
			Location: strings.TrimSpace(resp.Header.Get("Location")), Header: resp.Header, Body: body}
		if int64(len(body)) > maxBytes {
			r.Body, r.Truncated = body[:maxBytes], true
		}
		return r, nil
	}
}
