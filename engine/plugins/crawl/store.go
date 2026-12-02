// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"context"
	"net/url"
	"path"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamfile "github.com/owasp-amass/open-asset-model/file"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

// store records one host's crawl: each page read as a File linked from its
// URL, the URLs the page links to (File --contains--> URL), the scripts it
// loads (File --contains--> File), its login forms, and, at the end, the
// in-scope hosts and documents it found.
type store struct {
	e       *et.Event
	p       *plugin
	host    string
	pages   int
	links   int
	scripts int
	answers int                    // answers stored, robots.txt's included
	walked  int                    // pages read within their TTL, walked through their stored links
	hosts   map[string]*dbt.Entity // in-scope hosts found, to dispatch
	docs    map[string]*dbt.Entity // document URLs on hosts in scope, to dispatch
	inHost  map[string]bool        // whether a host is in scope, asked once
}

func newStore(e *et.Event, p *plugin, host string) *store {
	return &store{e: e, p: p, host: host, hosts: map[string]*dbt.Entity{}, docs: map[string]*dbt.Entity{},
		inHost: map[string]bool{host: true}}
}

// page stores what the crawl fetched: the answer's status and headers on the
// URL, and, for a page answered 200, the page as a File with its links.
func (s *store) page(ctx context.Context, pg Page) {
	sess, src := s.e.Session, s.p.source
	if s.tooLong(pg.URL) {
		return
	}
	urlent := s.response(ctx, pg.URL, s.host, pg.Status, pg.Headers)
	if urlent == nil || pg.Status != 200 {
		return
	}
	u := support.RawURLToOAM(pg.URL)
	if u == nil {
		return
	}

	file := &oamfile.File{URL: u.Raw, Name: path.Base(u.Path), Type: semantics.MediaType(pg.ContentType),
		Size: pg.Size}
	fent := support.LinkAsset(ctx, sess, urlent, "file", file, src)
	if fent == nil {
		return
	}
	s.pages++
	if title := strings.TrimSpace(clip(pg.Title, s.p.rules.MaxTitle)); title != "" {
		_, _ = sess.DB().CreateEntityProperty(ctx, fent, &oamgen.SimpleProperty{PropertyName: "title",
			PropertyValue: title})
	}
	if pg.Canonical != "" && pg.Canonical != pg.URL && !s.tooLong(pg.Canonical) {
		_, _ = sess.DB().CreateEntityProperty(ctx, urlent, &oamgen.SimpleProperty{
			PropertyName: semantics.CanonicalProperty, PropertyValue: pg.Canonical})
	}
	for _, f := range pg.Forms {
		if f.Password && f.Action != "" && !s.tooLong(f.Action) {
			_, _ = sess.DB().CreateEntityProperty(ctx, urlent, &oamgen.SimpleProperty{
				PropertyName: semantics.LoginFormProperty, PropertyValue: f.Action})
		}
	}
	// the page's fingerprints, as the HTTP probe stores a service's; its
	// content hash is left out, since a dynamic page's changes every crawl
	for _, fp := range fingerprint.FromHTTP(pg.Headers, string(pg.Body)) {
		if fp.Name != fingerprint.BodySHA256 {
			support.StoreFingerprint(s.e, urlent, src, fp.Name, fp.Value)
		}
	}

	for _, l := range pickLinks(s.host, pg.Links, s.p.rules.MaxLinks) {
		s.link(ctx, fent, l)
	}
	for i, l := range pg.Scripts {
		if i >= s.p.rules.MaxLinks {
			break
		}
		s.script(ctx, fent, l)
	}
}

// script records a script the page loads as a File of the script media type
// (File --contains--> File), so a page's dependencies are told apart from its
// links. A host in scope it is served from, found for the first time, is
// linked as a host the page names (File --contains--> FQDN) and dispatched.
func (s *store) script(ctx context.Context, fent *dbt.Entity, raw string) {
	if s.tooLong(raw) {
		return
	}
	u := support.RawURLToOAM(raw)
	if u == nil {
		return
	}
	sess, src := s.e.Session, s.p.source
	f := &oamfile.File{URL: u.Raw, Name: path.Base(u.Path), Type: s.p.rules.ScriptType}
	if support.LinkAsset(ctx, sess, fent, "contains", f, src) == nil {
		return
	}
	s.scripts++

	host := strings.ToLower(u.Host)
	if _, known := s.hosts[host]; known || host == s.host || !s.inScope(host) {
		return
	}
	s.hosts[host] = support.LinkAsset(ctx, sess, fent, "contains", &oamdns.FQDN{Name: host}, src)
}

// sameSite records that the page at raw is the same site as the page at
// first (a catch-all virtual host serving another host's site), as a
// same_site_as property on raw's URL.
func (s *store) sameSite(ctx context.Context, raw, first string) {
	if ent := support.StoreHostFile(ctx, s.e.Session, raw, s.host, s.p.source); ent != nil {
		_, _ = s.e.Session.DB().CreateEntityProperty(ctx, ent, &oamgen.SimpleProperty{
			PropertyName: semantics.SameSiteProperty, PropertyValue: first})
	}
}

// response stores an answer's status and kept headers on its URL, linked to
// host, and returns the URL's entity, or nil when it was not stored.
func (s *store) response(ctx context.Context, raw, host string, status int, header map[string][]string) *dbt.Entity {
	s.answers++
	urlent := support.StoreHostFile(ctx, s.e.Session, raw, host, s.p.source)
	if urlent != nil {
		_, _ = s.e.Session.DB().CreateEntityProperty(ctx, urlent, &oamurl.HTTPResponseProperty{Status: status,
			Headers: keptHeaders(header, s.p.volatile, s.p.rules)})
		// the URL was read now: within its TTL, a crawl walks it instead
		support.MarkAssetMonitored(s.e.Session, urlent, s.p.source)
	}
	return urlent
}

// pickLinks returns at most limit of a page's links: the first link to each
// host other than the page's own, then the page's host's links, then the
// rest, each in page order, so a page's own navigation crowds out no host.
func pickLinks(host string, links []string, limit int) []string {
	hostOf := func(raw string) string {
		if u, err := url.Parse(raw); err == nil {
			return strings.ToLower(u.Hostname())
		}
		return ""
	}
	var first, own, rest []string
	named := map[string]bool{host: true}
	for _, l := range links {
		switch h := hostOf(l); {
		case h == host:
			own = append(own, l)
		case !named[h]:
			named[h] = true
			first = append(first, l)
		default:
			rest = append(rest, l)
		}
	}
	out := make([]string, 0, len(links))
	out = append(append(append(out, first...), own...), rest...)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// found returns the other hosts in scope the crawl found, in name order.
func (s *store) found() []string {
	out := make([]string, 0, len(s.hosts))
	for h := range s.hosts {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// link records a URL the page names. A document on a host in scope is
// handed to the document collector, and a host in scope found for the
// first time is dispatched.
func (s *store) link(ctx context.Context, fent *dbt.Entity, raw string) {
	if s.tooLong(raw) {
		return
	}
	u := support.RawURLToOAM(raw)
	if u == nil {
		return
	}
	sess, src := s.e.Session, s.p.source
	ent := support.LinkAsset(ctx, sess, fent, "contains", u, src)
	if ent == nil {
		return
	}
	s.links++

	host := strings.ToLower(u.Host)
	if !s.inScope(host) {
		return
	}
	_, doc := semantics.Documents().DocumentFor(u.Path)
	_, known := s.hosts[host]
	newHost := host != s.host && !known
	if !doc && !newHost {
		return
	}
	fq := support.LinkAsset(ctx, sess, ent, "domain", &oamdns.FQDN{Name: host}, src)
	if doc {
		s.docs[u.Raw] = ent
	}
	if newHost {
		s.hosts[host] = fq
	}
}

// tooLong reports whether a URL a page gave is longer than is stored
// (crawler.json max_url); the page's author decides how long it is.
func (s *store) tooLong(raw string) bool {
	return s.p.rules.MaxURL > 0 && len(raw) > s.p.rules.MaxURL
}

// inScope reports whether a host is in scope or admitted, asking once.
func (s *store) inScope(host string) bool {
	in, ok := s.inHost[host]
	if !ok {
		in = support.HostInScope(s.e, host)
		s.inHost[host] = in
	}
	return in
}

// dispatch sends the in-scope hosts and the documents found on as findings.
func (s *store) dispatch() {
	var fqdns []*dbt.Entity
	for _, ent := range s.hosts {
		if ent != nil {
			fqdns = append(fqdns, ent)
		}
	}
	support.ProcessFQDNsWithSource(s.e, fqdns, s.p.source)

	for raw, ent := range s.docs {
		_ = s.e.Dispatcher.DispatchEvent(&et.Event{Name: raw, Entity: ent, Session: s.e.Session})
	}
}
