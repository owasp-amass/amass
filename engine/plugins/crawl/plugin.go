// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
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

	mu sync.Mutex
	// sessions is what the plugin remembers of each session, forgotten when
	// the session ends (memory)
	sessions map[string]*crawlMemory
}

// NewCrawler returns the web crawler plugin.
func NewCrawler() et.Plugin {
	return &plugin{name: "Crawler", source: &et.Source{Name: "Crawler", Confidence: 90},
		sessions: map[string]*crawlMemory{}}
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
	// a host handed off as another crawl's linked or canonical site is
	// walked one hop only
	c.walk(e, host, since, c.follows(e, host))
	return nil
}

// crawled is what a crawl of one host came to: whether the host answered
// anything (robots.txt or a page), the other hosts in scope its pages link
// to, in name order, the host in scope its first page declares its canonical
// site, when that is not the host, and whether the host repeats another
// host's site (so it was read no further than its first page, or not at all).
// home is the status of the last answer of a crawl that read the home page
// alone, or zero.
type crawled struct {
	answered  bool
	found     []string
	canonical string
	sameSite  bool
	home      int
	// noRobots is set when the origin has no robots.txt (a 4xx answer)
	noRobots bool
}

// homeOnlyPages bounds a crawl that reads a site's home page alone: the
// pages a home page's redirects pass through, and the first that answers 200.
const homeOnlyPages = 6

// errHomeRead stops a crawl that reads a site's home page alone.
var errHomeRead = errors.New("the home page was read")

// crawl crawls host's default HTTPS origin, fetching only the URLs not read
// since (their URL->File TTL) and walking the others through their stored
// links. A host whose home page was found to repeat another host's site
// since then is not walked. With homeOnly the crawl ends at the first page
// that answers 200, the home page or where it redirects, for a site whose
// other pages a heavier crawler reads.
func (c *plugin) crawl(e *et.Event, host string, since time.Time, homeOnly bool) crawled {
	budget := time.Duration(c.rules.MaxSeconds) * time.Second
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), budget+time.Minute)
	defer cancel()

	s := newStore(e, c, host)
	origin := "https://" + host
	if first := c.knownSameSite(ctx, e, origin+"/", since); first != "" {
		e.Session.Log().Info("site skipped", "host", host, "same_site_as", first,
			slog.Group("plugin", "name", c.name, "handler", c.name+"-Handler"))
		return crawled{answered: true, sameSite: true}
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
	req := Request{
		Seeds:    []string{origin + "/"},
		Follow:   follow,
		MaxPages: c.rules.MaxPages,
		MaxDepth: c.rules.MaxDepth,
		MaxBytes: c.rules.MaxBytes,
		Deadline: time.Now().Add(budget),
	}
	var sitemap []string
	if homeOnly {
		// the home page is fetched, so that its answer is stored and the
		// site is known not to repeat another's
		req.MaxPages = homeOnlyPages
	} else {
		sitemap = c.sitemapSeeds(ctx, e, host)
		req.Seeds = append(req.Seeds, sitemap...)
		req.Fresh = func(fctx context.Context, u string) ([]string, bool) { return c.fresh(fctx, e, s, u, since) }
	}
	var sameAs, canonical string
	var home int
	fingerprinted := false
	err := crawler.Crawl(ctx, req, func(p Page) error {
		s.page(ctx, p)
		if homeOnly {
			home = p.Status
		}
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
		if homeOnly && p.Status == http.StatusOK {
			return errHomeRead
		}
		return nil
	})
	if errors.Is(err, errSameSite) || errors.Is(err, errHomeRead) {
		err = nil
	}
	// the scripts the stored pages load are asked for what they disclose. A
	// site handed to the heavier crawler is left to it: it reads the whole
	// site's, and gives the site back if it cannot.
	if !homeOnly {
		s.readAsked(ctx)
	}
	s.dispatch()

	answered := s.answers > 0
	attrs := []any{"host", host, "robots", answer, "pages", s.pages, "walked", s.walked, "links", s.links,
		"redirects", s.redirects, "scripts", s.scripts, "scripts_read", s.scriptsRead, "emails", len(s.emails),
		"phones", s.phones, "sitemap_seeds", len(sitemap), "answered", answered}
	if sameAs != "" {
		attrs = append(attrs, "same_site_as", sameAs)
	}
	if homeOnly {
		attrs = append(attrs, "home_page_only", true)
	}
	if failed > 0 {
		attrs = append(attrs, "failed", failed, "last_error", lastErr.Error())
	}
	if err != nil {
		attrs = append(attrs, "stopped", err.Error())
	}
	attrs = append(attrs, slog.Group("plugin", "name", c.name, "handler", c.name+"-Handler"))
	e.Session.Log().Info("site crawled", attrs...)
	return crawled{answered: answered, found: s.found(), canonical: canonical, sameSite: sameAs != "", home: home,
		noRobots: strings.HasPrefix(answer, "none:")}
}
