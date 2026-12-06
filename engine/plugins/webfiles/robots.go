// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package webfiles reads the files a live web host in scope publishes for
// crawlers, apps and browser plugins (semantics web_files.json), each kind
// from its own plugin: robots.txt and the sitemaps it names, the
// app-association files, and the cross-domain policy files. They run in
// active mode only, read the host's default HTTPS origin, and are paced like
// the other probes to that host.
package webfiles

import (
	"context"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// robots records a host's robots.txt, the paths it disallows (stored as URLs
// on the same origin, never fetched) and the sitemaps it names, or the
// default sitemap when it names none. A sitemap index is followed one level,
// the pages listed are stored up to a cap, and a page on an in-scope host not
// yet known is dispatched.
type robots struct {
	name    string
	log     *slog.Logger
	source  *et.Source
	catalog semantics.WebFiles
}

// NewRobots returns the plugin that reads robots.txt and sitemaps.
func NewRobots() et.Plugin {
	return &robots{
		name:   "Robots-Sitemaps",
		source: &et.Source{Name: "Robots-Sitemaps", Confidence: 90},
	}
}

func (r *robots) Name() string { return r.name }

func (r *robots) Start(reg et.Registry) error {
	r.log = reg.Log().WithGroup("plugin").With("name", r.name)
	r.catalog = semantics.WebFilesCatalog()

	if err := reg.RegisterHandler(&et.Handler{
		Plugin:       r,
		Name:         r.name + "-Handler",
		Position:     41,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.URL), string(oam.FQDN)},
		EventType:    oam.Service,
		Callback:     r.check,
	}); err != nil {
		return err
	}

	r.log.Info("Plugin started")
	return nil
}

func (r *robots) Stop() { r.log.Info("Plugin stopped") }

func (r *robots) check(e *et.Event) error {
	host, err := support.WebHostToCheck(e, oam.URL, r.source, r.name)
	if err != nil || host == "" {
		return err
	}
	ck := support.NewWebCheck(e, r.source)
	defer ck.Done()

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 5*time.Minute)
	defer cancel()

	origin := "https://" + host
	var parent *dbt.Entity
	var maps []string
	// read once a session: the crawler reads it too
	body, err := support.ProbeRobots(e, host, origin+r.catalog.Robots.Path, int64(r.catalog.Robots.MaxBytes))
	ck.Saw(err)
	if err == nil {
		f := parseRobots(string(body), r.catalog.Robots.MaxDisallowed, r.catalog.Sitemaps.MaxSitemaps)
		parent = r.storeRobots(ctx, e, host, origin, f)
		maps = f.sitemaps
	}
	if len(maps) == 0 {
		maps = []string{origin + r.catalog.Sitemaps.DefaultPath}
	}

	w := &sitemapWalk{r: r, e: e, ck: ck, ctx: ctx, budget: r.catalog.Sitemaps.MaxPages,
		hosts: map[string]*dbt.Entity{}}
	for _, loc := range maps {
		w.read(parent, loc, 0)
	}
	w.dispatch()
	return nil
}

// storeRobots records the robots.txt URL, joined to its host, and the paths
// it disallows.
func (r *robots) storeRobots(ctx context.Context, e *et.Event, host, origin string, f robotsFile) *dbt.Entity {
	ent := support.StoreHostFile(ctx, e.Session, origin+r.catalog.Robots.Path, host, r.source)
	if ent == nil {
		return nil
	}
	for _, p := range f.disallowed {
		if u := support.RawURLToOAM(origin + p); u != nil {
			support.LinkAsset(ctx, e.Session, ent, "disallowed", u, r.source)
		}
	}
	return ent
}

// sitemapWalk reads one host's sitemaps within a page budget.
type sitemapWalk struct {
	r      *robots
	e      *et.Event
	ck     *support.WebCheck
	ctx    context.Context
	budget int
	hosts  map[string]*dbt.Entity // in-scope page hosts to dispatch
}

// read records the sitemap at loc, linked from parent (the robots.txt or
// sitemap index naming it), and, when its host is in scope, reads it: the
// sitemaps an index lists (one level) and the pages a sitemap lists.
func (w *sitemapWalk) read(parent *dbt.Entity, loc string, depth int) {
	sess := w.e.Session
	host := urlHost(loc)
	if host == "" {
		return
	}
	ent := support.StoreHostFile(w.ctx, sess, loc, host, w.r.source)
	if ent == nil {
		return
	}
	if parent != nil {
		support.Link(w.ctx, sess, parent, "sitemap", ent, w.r.source)
	}
	if !support.HostInScope(w.e, host) {
		return
	}

	c := w.r.catalog.Sitemaps
	body, err := support.ProbeBody(w.e, host, loc, c.MaxBytes)
	w.ck.Saw(err)
	if err != nil {
		return
	}
	sm := parseSitemap(body, c.MaxBytes)
	if depth == 0 {
		for i, child := range sm.sitemaps {
			if i >= c.MaxChildren {
				break
			}
			w.read(ent, child, depth+1)
		}
	}
	for _, page := range sm.pages {
		if w.budget <= 0 {
			return
		}
		w.page(ent, host, page)
	}
}

// page records a page a sitemap lists, skipping static files. A page on
// another host is joined to that host when it is in scope, so the host is
// found through it.
func (w *sitemapWalk) page(sitemap *dbt.Entity, sitemapHost, raw string) {
	u := support.RawURLToOAM(raw)
	if u == nil || w.r.catalog.Sitemaps.SkipsPage(u.Path) {
		return
	}
	sess := w.e.Session
	ent := support.LinkAsset(w.ctx, sess, sitemap, "page", u, w.r.source)
	if ent == nil {
		return
	}
	w.budget--

	host := strings.ToLower(u.Host)
	if host == sitemapHost || !support.HostInScope(w.e, host) {
		return
	}
	if fq := support.LinkAsset(w.ctx, sess, ent, "domain", &oamdns.FQDN{Name: host}, w.r.source); fq != nil {
		w.hosts[host] = fq
	}
}

// dispatch sends the in-scope page hosts on as findings.
func (w *sitemapWalk) dispatch() {
	ents := make([]*dbt.Entity, 0, len(w.hosts))
	for _, ent := range w.hosts {
		ents = append(ents, ent)
	}
	support.ProcessFQDNsWithSource(w.e, ents, w.r.source)
}

// urlHost returns the lowercase host name of an http(s) URL, or "". It is
// support.URLHost(raw, "http", "https") kept here on purpose: the parsers of
// this package use it and import nothing of the engine, so that they can be
// fuzzed on their own.
func urlHost(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	return strings.ToLower(u.Hostname())
}
