// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"context"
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
	oamplat "github.com/owasp-amass/open-asset-model/platform"
	oamurl "github.com/owasp-amass/open-asset-model/url"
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

	mu sync.Mutex
	// sessions is what the plugin remembers of each session, forgotten when
	// the session ends (memory)
	sessions map[string]*crawlMemory
}

// crawlMemory is what the plugin remembers of one session.
type crawlMemory struct {
	walked map[string]bool   // the hosts walked or being walked
	sites  map[string]string // the first host whose first page had each fingerprint
}

// errSameSite stops a crawl whose home page is a site already crawled.
var errSameSite = errors.New("the home page is a site already crawled")

// NewCrawler returns the web crawler plugin.
func NewCrawler() et.Plugin {
	return &plugin{name: "Crawler", source: &et.Source{Name: "Crawler", Confidence: 90},
		sessions: map[string]*crawlMemory{}}
}

// memory returns what the plugin remembers of the session. It is forgotten
// when the session ends, so an engine that runs many sessions does not keep
// every host any of them walked. The caller holds mu.
func (c *plugin) memory(sess et.Session) *crawlMemory {
	id := sess.ID().String()
	m := c.sessions[id]
	if m == nil {
		m = &crawlMemory{walked: map[string]bool{}, sites: map[string]string{}}
		c.sessions[id] = m
		context.AfterFunc(sess.Ctx(), func() {
			c.mu.Lock()
			delete(c.sessions, id)
			c.mu.Unlock()
		})
	}
	return m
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

// check walks the site of a web Service event's host, then the hosts its
// pages link to. A site is walked once a session; each URL keeps its own TTL
// (URL->File), so a page read within it is walked through its stored links
// instead of fetched, and a host that could not be reached is tried again.
func (c *plugin) check(e *et.Event) error {
	host := support.WebHost(e)
	if host == "" {
		return nil
	}
	since, err := support.TTLStartTime(e.Session.Config(), string(oam.URL), string(oam.File), c.name)
	if err != nil {
		return err
	}
	c.walk(e, host, since, true)
	return nil
}

// walk walks host's site once in the session, and reports whether it did.
// A host whose first page declares another host in scope its canonical site
// is left for that site, which is walked instead. With follow, the hosts in
// scope the pages link to are walked too, one hop, so an origin whose web
// service was found before the crawler ran is read.
func (c *plugin) walk(e *et.Event, host string, since time.Time, follow bool) bool {
	if !c.begin(e, host) {
		return false
	}
	answered, found, canonical := c.crawl(e, host, since)
	c.end(e, host, answered)
	if canonical != "" {
		c.walk(e, canonical, since, false)
	}
	if !follow {
		return true
	}

	followed := 0
	for _, h := range found {
		if followed >= c.rules.MaxFollowedHosts || e.Session.Ctx().Err() != nil {
			break
		}
		if c.webFilesRead(e, h) && c.walk(e, h, since, false) {
			followed++
		}
	}
	return true
}

// begin claims host for the session, reporting false when it was walked or
// is being walked; end releases the claim of a host that answered nothing,
// so a later event of the session may try it again.
func (c *plugin) begin(e *et.Event, host string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	m := c.memory(e.Session)
	if m.walked[host] {
		return false
	}
	m.walked[host] = true
	return true
}

func (c *plugin) end(e *et.Event, host string, answered bool) {
	if answered {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	delete(c.memory(e.Session).walked, host)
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

// sameSite returns the host crawled earlier in the session whose first page
// answered 200 was the same page as host's (siteKeys: the same body, or the
// same title and link targets), or "" after recording host's as the first.
func (c *plugin) sameSite(e *et.Event, host string, p Page) string {
	keys := siteKeys(host, p, c.rules.SameSiteMinLinks)

	c.mu.Lock()
	defer c.mu.Unlock()

	sites := c.memory(e.Session).sites
	for _, k := range keys {
		if first, ok := sites[k]; ok && first != host {
			return first
		}
	}
	for _, k := range keys {
		sites[k] = host
	}
	return ""
}

// crawl crawls host's default HTTPS origin, fetching only the URLs not read
// since (their URL->File TTL) and walking the others through their stored
// links. It returns whether the host answered anything (robots.txt or a
// page), the other hosts in scope its pages link to, in name order, and the
// host in scope its first page declares its canonical site, when that is not
// host. A host whose home page was found to repeat another host's site
// since then is not walked.
func (c *plugin) crawl(e *et.Event, host string, since time.Time) (bool, []string, string) {
	budget := time.Duration(c.rules.MaxSeconds) * time.Second
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), budget+time.Minute)
	defer cancel()

	s := newStore(e, c, host)
	origin := "https://" + host
	if first := c.knownSameSite(ctx, e, origin+"/", since); first != "" {
		e.Session.Log().Info("site skipped", "host", host, "same_site_as", first,
			slog.Group("plugin", "name", c.name, "handler", c.name+"-Handler"))
		return true, nil, ""
	}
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
		maxLinks: c.rules.MaxPageLinks, maxURL: c.rules.MaxURL}
	sitemap := c.sitemapSeeds(ctx, e, host)
	var sameAs, canonical string
	fingerprinted := false
	err := crawler.Crawl(ctx, Request{
		Seeds:    append([]string{origin + "/"}, sitemap...),
		Fresh:    func(fctx context.Context, u string) ([]string, bool) { return c.fresh(fctx, e, s, u, since) },
		Follow:   follow,
		MaxPages: c.rules.MaxPages,
		MaxDepth: c.rules.MaxDepth,
		MaxBytes: c.rules.MaxBytes,
		Deadline: time.Now().Add(budget),
	}, func(p Page) error {
		s.page(ctx, p)
		// a host that serves a site already crawled in the session (a
		// catch-all virtual host) is read no further than the first page it
		// answered, its home page or where its home page redirects
		if !fingerprinted && p.Status == http.StatusOK && len(p.Body) > 0 {
			fingerprinted = true
			// the page names another host in scope as its canonical site
			if ch := support.URLHost(p.Canonical, "http", "https"); ch != "" && ch != host && s.inScope(ch) {
				sameAs, canonical = ch, ch
				s.sameSite(ctx, origin+"/", "https://"+ch+"/")
				return errSameSite
			}
			if first := c.sameSite(e, host, p); first != "" {
				sameAs = first
				s.sameSite(ctx, origin+"/", "https://"+first+"/")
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
	attrs := []any{"host", host, "robots", answer, "pages", s.pages, "walked", s.walked, "links", s.links,
		"redirects", s.redirects, "scripts", s.scripts, "emails", len(s.emails), "phones", s.phones, "sitemap_seeds", len(sitemap),
		"answered", answered}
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
	return answered, s.found(), canonical
}

// fresh reports the stored links of a page read since (its URL->File TTL):
// the URLs its stored File holds, or the URL its stored redirect names. The
// crawl walks such a page instead of fetching it.
func (c *plugin) fresh(ctx context.Context, e *et.Event, s *store, raw string, since time.Time) ([]string, bool) {
	ent := c.urlEntity(ctx, e, raw)
	if ent == nil || !support.AssetMonitoredWithinTTL(e.Session, ent, c.source, since) {
		return nil, false
	}

	var links []string
	for _, f := range c.targets(ctx, e, ent, "file") {
		for _, l := range c.targets(ctx, e, f, "contains") {
			if u, ok := l.Asset.(*oamurl.URL); ok {
				links = append(links, u.Raw)
			}
		}
	}
	if len(links) == 0 {
		if loc := c.storedRedirect(ctx, e, ent, raw); loc != "" {
			links = append(links, loc)
		}
	}
	s.walked++
	return links, true
}

// storedRedirect returns the URL the latest stored answer of a URL redirects
// to, resolved against it, or "".
func (c *plugin) storedRedirect(ctx context.Context, e *et.Event, ent *dbt.Entity, raw string) string {
	tags, err := e.Session.DB().FindEntityTags(ctx, ent, time.Time{}, "http_response")
	if err != nil {
		return ""
	}
	var latest time.Time
	var loc string
	for _, t := range tags {
		r, ok := t.Property.(*oamurl.HTTPResponseProperty)
		if !ok || r.Status < 300 || r.Status >= 400 || len(r.Headers["Location"]) == 0 || t.LastSeen.Before(latest) {
			continue
		}
		latest, loc = t.LastSeen, r.Headers["Location"][0]
	}
	if base, err := url.Parse(raw); err == nil && loc != "" {
		return resolve(base, loc)
	}
	return ""
}

// knownSameSite returns the home page URL a host's home page (at home) was
// found to repeat since, from its same_site_as property, or "".
func (c *plugin) knownSameSite(ctx context.Context, e *et.Event, home string, since time.Time) string {
	ent := c.urlEntity(ctx, e, home)
	if ent == nil {
		return ""
	}
	tags, err := e.Session.DB().FindEntityTags(ctx, ent, since, semantics.SameSiteProperty)
	if err != nil || len(tags) == 0 {
		return ""
	}
	return tags[0].Property.Value()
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
	var first *url.URL
	for hop := 0; ; hop++ {
		u, err := url.Parse(raw)
		if err != nil {
			return robotsRules{}, "unavailable: bad redirect"
		}
		if first == nil {
			first = u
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
			case !support.RedirectAllowed(first, nu, s.inScope):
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
	client := support.NoRedirects(e.Session.Clients().Probe)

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
