// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamplat "github.com/owasp-amass/open-asset-model/platform"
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

	mu     sync.Mutex
	active map[string]bool   // the hosts being crawled, by session
	sites  map[string]string // the first host whose home page had a fingerprint, by session
}

// errSameSite stops a crawl whose home page is a site already crawled.
var errSameSite = errors.New("the home page is a site already crawled")

// NewCrawler returns the web crawler plugin.
func NewCrawler() et.Plugin {
	return &plugin{name: "Crawler", source: &et.Source{Name: "Crawler", Confidence: 90},
		active: map[string]bool{}, sites: map[string]string{}}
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

// check crawls the host of a web Service event, then hosts it links to. A
// host is marked crawled (its Service and FQDN) only once it answered, so one
// that could not be reached is tried again by a later event or run instead
// of waiting out the TTL.
func (c *plugin) check(e *et.Event) error {
	host, err := support.WebHostToCheck(e, oam.File, c.source, c.name)
	if err != nil || host == "" {
		return err
	}
	since, err := support.TTLStartTime(e.Session.Config(), string(oam.Service), string(oam.File), c.name)
	if err != nil {
		return err
	}
	fq := c.due(e, host, since)
	if fq == nil || !c.begin(e, host) {
		return nil
	}
	answered, found := c.crawl(e, host)
	c.end(e, host)
	if answered {
		support.MarkAssetMonitored(e.Session, e.Entity, c.source)
		support.MarkAssetMonitored(e.Session, fq, c.source)
	}

	// the hosts in scope the crawl found linked, one hop, so an origin
	// whose web service was found before the crawler ran is read too
	followed := 0
	for _, h := range found {
		if followed >= c.rules.MaxFollowedHosts || e.Session.Ctx().Err() != nil {
			break
		}
		if !c.webFilesRead(e, h) {
			continue
		}
		if hfq := c.due(e, h, since); hfq != nil && c.begin(e, h) {
			if ok, _ := c.crawl(e, h); ok {
				support.MarkAssetMonitored(e.Session, hfq, c.source)
			}
			c.end(e, h)
			followed++
		}
	}
	return nil
}

// begin claims host for one crawl at a time in the session, reporting false
// when it is already being crawled; end releases it.
func (c *plugin) begin(e *et.Event, host string) bool {
	key := e.Session.ID().String() + "|" + host
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.active[key] {
		return false
	}
	c.active[key] = true
	return true
}

func (c *plugin) end(e *et.Event, host string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	delete(c.active, e.Session.ID().String()+"|"+host)
}

// webFilesSource is the web files' Robots-Sitemaps plugin, which reads a
// host's robots.txt and sitemaps from the same Service event, earlier in the
// pipeline.
const webFilesSource = "Robots-Sitemaps"

// webFilesRead reports whether the Robots-Sitemaps plugin read host's web
// service (port 443) within its TTL, and before this session began: the host
// serves the web, its sitemaps are stored for the crawl's seeds, and no
// Service event of this session will bring the crawler to it. A host the
// plugin reads during this session has its own Service event, which reaches
// the crawler after the plugin has stored its sitemaps; the plugin marks a
// service when it starts reading it, so a mark made during the session does
// not say its sitemaps are stored yet. A host that serves no web is not
// tried.
func (c *plugin) webFilesRead(e *et.Event, host string) bool {
	ctx, db := e.Session.Ctx(), e.Session.DB()
	fqs, err := db.FindEntitiesByContent(ctx, oam.FQDN, time.Time{}, 1, dbt.ContentFilters{"name": host})
	if err != nil || len(fqs) == 0 {
		return false
	}
	since, err := support.TTLStartTime(e.Session.Config(), string(oam.Service), string(oam.URL), webFilesSource)
	if err != nil {
		return false
	}
	src := &et.Source{Name: webFilesSource}
	for _, svc := range c.targets(ctx, e, fqs[0], "port") {
		serv, ok := svc.Asset.(*oamplat.Service)
		if !ok {
			continue
		}
		if _, proto, port, ok := support.ServiceAddress(serv); ok && proto == "tcp" && port == httpsPort &&
			support.AssetMonitoredWithinTTL(e.Session, svc, src, since) &&
			!support.AssetMonitoredWithinTTL(e.Session, svc, src, e.Session.StartTime()) {
			return true
		}
	}
	return false
}

// httpsPort is the port of a host's default HTTPS origin.
const httpsPort = 443

// sameSite returns the host crawled earlier in the session whose home page
// had the same body as host's, with each host's own name left out (so links
// to itself do not tell two copies of a site apart), or "" after recording
// host's as the first.
func (c *plugin) sameSite(e *et.Event, host string, body []byte) string {
	sum := sha256.Sum256(bytes.ReplaceAll(bytes.ToLower(body), []byte(strings.ToLower(host)), nil))
	key := e.Session.ID().String() + "|" + hex.EncodeToString(sum[:])

	c.mu.Lock()
	defer c.mu.Unlock()

	if first, ok := c.sites[key]; ok && first != host {
		return first
	}
	c.sites[key] = host
	return ""
}

// due returns host's FQDN when the host was not crawled within the TTL, by
// its Service's event or as a host another crawl found, or nil.
func (c *plugin) due(e *et.Event, host string, since time.Time) *dbt.Entity {
	ent, err := e.Session.DB().CreateAsset(e.Session.Ctx(), &oamdns.FQDN{Name: host})
	if err != nil || ent == nil || support.AssetMonitoredWithinTTL(e.Session, ent, c.source, since) {
		return nil
	}
	return ent
}

// crawl crawls host's default HTTPS origin and returns whether the host
// answered anything (robots.txt or a page) and the other hosts in scope its
// pages link to, in name order.
func (c *plugin) crawl(e *et.Event, host string) (bool, []string) {
	budget := time.Duration(c.rules.MaxSeconds) * time.Second
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), budget+time.Minute)
	defer cancel()

	s := newStore(e, c, host)
	origin := "https://" + host
	robots, answer := c.robots(ctx, s, origin)
	follow := func(u *url.URL) bool {
		return u.Scheme == "https" && u.Host == host && robots.allows(u.RequestURI())
	}

	if answer == "rules" && !robots.allows("/") {
		answer += "; home page disallowed"
	}
	// fetches that got no answer, counted for the log
	var failed int
	var lastErr error
	fetch := c.fetcher(e, host)
	counted := func(fctx context.Context, u string, maxBytes int64) (*Response, error) {
		resp, err := fetch(fctx, u, maxBytes)
		if err != nil {
			failed, lastErr = failed+1, err
		}
		return resp, err
	}

	var crawler Crawler = &builtin{fetch: counted, reads: c.rules.ReadsPage, skips: skips,
		maxLinks: c.rules.MaxPageLinks}
	sitemap := c.sitemapSeeds(ctx, e, host)
	var sameAs string
	err := crawler.Crawl(ctx, Request{
		Seeds:    append([]string{origin + "/"}, sitemap...),
		Follow:   follow,
		MaxPages: c.rules.MaxPages,
		MaxDepth: c.rules.MaxDepth,
		MaxBytes: c.rules.MaxBytes,
		Deadline: time.Now().Add(budget),
	}, func(p Page) error {
		s.page(ctx, p)
		// a host that serves a site already crawled in the session (a
		// catch-all virtual host) is read no further than its home page
		if p.URL == origin+"/" && p.Status == http.StatusOK && len(p.Body) > 0 {
			if first := c.sameSite(e, host, p.Body); first != "" {
				sameAs = first
				s.sameSite(ctx, p.URL, "https://"+first+"/")
				return errSameSite
			}
		}
		return nil
	})
	if errors.Is(err, errSameSite) {
		err = nil
	}
	s.dispatch()

	answered := s.answers > 0
	attrs := []any{"host", host, "robots", answer, "pages", s.pages, "links", s.links, "scripts", s.scripts,
		"sitemap_seeds", len(sitemap), "answered", answered}
	if sameAs != "" {
		attrs = append(attrs, "same_site_as", sameAs)
	}
	if failed > 0 {
		attrs = append(attrs, "failed", failed, "last_error", lastErr.Error())
	}
	if err != nil {
		attrs = append(attrs, "stopped", err.Error())
	}
	attrs = append(attrs, slog.Group("plugin", "name", c.name, "handler", c.name+"-Handler"))
	e.Session.Log().Info("site crawled", attrs...)
	return answered, s.found()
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

// robots reads the origin's robots.txt as RFC 9309 says, storing each answer:
// its rules for every crawler when it answers 200; none when it answers 4xx,
// redirects to a host out of scope, or redirects more than robots_redirects
// times; and nothing allowed when it cannot be read (5xx, no answer). A
// redirect to a host in scope is followed. It also returns the outcome, for
// the log.
func (c *plugin) robots(ctx context.Context, s *store, origin string) (robotsRules, string) {
	raw := origin + "/robots.txt"
	for hop := 0; ; hop++ {
		u, err := url.Parse(raw)
		if err != nil {
			return robotsRules{}, "unavailable: bad redirect"
		}
		host := strings.ToLower(u.Hostname())
		resp, err := c.fetcher(s.e, host)(ctx, raw, c.rules.MaxBytes)
		if err != nil {
			return disallowAll, "unreadable: " + err.Error()
		}
		s.response(ctx, raw, host, resp.Status, resp.Header)

		switch {
		case resp.Status == http.StatusOK:
			return parseRobotsRules(string(resp.Body)), "rules"
		case resp.Status >= 300 && resp.Status < 400:
			next := resolve(u, resp.Location)
			nu, err := url.Parse(next)
			switch {
			case next == "" || err != nil:
				return robotsRules{}, fmt.Sprintf("unavailable: %d without a location", resp.Status)
			case hop >= c.rules.RobotsRedirects:
				return robotsRules{}, "unavailable: too many redirects"
			case (nu.Scheme != "https" && nu.Scheme != "http") || nu.Port() != "" ||
				!s.inScope(strings.ToLower(nu.Hostname())):
				return robotsRules{}, "unavailable: redirects out of scope to " + next
			}
			raw = next
		case resp.Status >= 400 && resp.Status < 500:
			return robotsRules{}, fmt.Sprintf("none: %d", resp.Status)
		default:
			return disallowAll, fmt.Sprintf("unreadable: %d", resp.Status)
		}
	}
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
