// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"context"
	"net"
	"net/url"
	"path"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	"github.com/owasp-amass/amass/v6/engine/plugins/support/product"
	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/amass/v6/internal/docmeta"
	"github.com/owasp-amass/amass/v6/internal/fingerprint"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/lens"
	"github.com/owasp-amass/amass/v6/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oamcon "github.com/owasp-amass/open-asset-model/contact"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamfile "github.com/owasp-amass/open-asset-model/file"
	oamplat "github.com/owasp-amass/open-asset-model/platform"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

// store records one host's crawl: each page read as a File linked from its
// URL, the URLs the page links to (File --contains--> URL), the scripts it
// loads (File --contains--> File), its forms, the outside scripts it loads
// without an integrity hash, and, at the end, the in-scope hosts and
// documents it found.
type store struct {
	e       *et.Event
	p       *plugin
	host    string
	pages   int
	links   int
	scripts int
	emails  map[string]*dbt.Entity // email addresses found, by entity ID, to dispatch
	phones  int                    // distinct phone numbers found
	numbers map[string]bool        // the phone numbers counted, in E.164 form
	answers int                    // answers stored, robots.txt's included
	walked  int                    // pages read within their TTL, walked through their stored links
	hosts   map[string]*dbt.Entity // in-scope hosts found, to dispatch
	docs    map[string]*dbt.Entity // document URLs on hosts in scope, to dispatch
	inHost  map[string]bool        // whether a host is in scope, asked once

	// redirects are the redirects stored (URL --redirects_to--> URL)
	redirects int
	// asked are the scripts and calls of the stored pages to ask once the
	// pages are stored (calls.go), and callsRead and scriptsRead how many
	// answers were read
	asked       asked
	callsRead   int
	scriptsRead int
	// used is the software already linked to the site's service in this
	// crawl, by product and version; products counts the products linked
	used     map[string]bool
	products int
}

func newStore(e *et.Event, p *plugin, host string) *store {
	return &store{e: e, p: p, host: host, hosts: map[string]*dbt.Entity{}, docs: map[string]*dbt.Entity{},
		emails: map[string]*dbt.Entity{}, numbers: map[string]bool{}, inHost: map[string]bool{host: true}}
}

// page stores what the crawl fetched: the answer's status and headers on the
// URL, and, for a page answered 200, the page as a File with its links.
func (s *store) page(ctx context.Context, pg Page) {
	if s.tooLong(pg.URL) {
		return
	}
	urlent := s.response(ctx, pg.URL, s.host, pg.Status, pg.Headers)
	if urlent != nil && pg.Status >= 300 && pg.Status < 400 {
		s.redirect(ctx, urlent, pg)
	}
	if urlent != nil && pg.Status == 200 {
		s.content(ctx, urlent, pg)
	}
}

// software stores what a page names as software as assets of the site's
// service, the Service the crawl was started for (Service --product_used-->
// Product, and ProductRelease with a version): what its answer's headers
// say, what it names
// as its generator, and the libraries a browser found it running. The page
// keeps the property that says so; the service gets the asset, each product
// and version once a crawl, so a site's pages do not each ask the database
// for the same software.
func (s *store) software(pg Page) {
	if s.e.Entity == nil {
		return
	}
	if _, ok := s.e.Entity.Asset.(*oamplat.Service); !ok {
		return
	}

	var fresh []lens.IdentifiedProduct
	gen := strings.TrimSpace(support.Clip(pg.Generator, s.p.rules.MaxTitle))
	for _, p := range lens.PageProducts(pg.Headers, gen, pg.Libraries) {
		if k := p.Product + "|" + p.Version; !s.used[k] {
			if s.used == nil {
				s.used = map[string]bool{}
			}
			s.used[k] = true
			fresh = append(fresh, p)
		}
	}
	linked, ents := product.LinkUsed(s.e.Session, s.e.Entity, fresh, s.p.source)
	s.products += linked
	for _, ent := range ents {
		if s.e.Dispatcher == nil {
			break
		}
		_ = s.e.Dispatcher.DispatchEvent(&et.Event{Name: ent.Asset.Key(), Entity: ent, Session: s.e.Session})
	}
}

// content stores a page that was read as a File linked from its URL's
// entity, with what the page holds: its title, generator, canonical URL,
// forms, unpinned scripts, libraries, contact details, fingerprints, links
// and scripts.
// It reports whether the File was stored.
func (s *store) content(ctx context.Context, urlent *dbt.Entity, pg Page) bool {
	sess, src := s.e.Session, s.p.source
	u := support.RawURLToOAM(pg.URL)
	if u == nil {
		return false
	}

	file := &oamfile.File{URL: u.Raw, Name: path.Base(u.Path), Type: semantics.MediaType(pg.ContentType),
		Size: pg.Size}
	fent := support.LinkAsset(ctx, sess, urlent, "file", file, src)
	if fent == nil {
		return false
	}
	s.pages++
	if title := strings.TrimSpace(support.Clip(pg.Title, s.p.rules.MaxTitle)); title != "" {
		support.AddProperty(ctx, sess, fent, semantics.PageTitleProperty, title, src)
	}
	if gen := strings.TrimSpace(support.Clip(pg.Generator, s.p.rules.MaxTitle)); gen != "" {
		support.AddProperty(ctx, sess, urlent, semantics.GeneratorProperty, gen, src)
	}
	for _, lib := range pg.Libraries {
		support.AddProperty(ctx, sess, urlent, semantics.LibraryProperty, lib, src)
	}
	s.software(pg)
	if pg.Canonical != "" && pg.Canonical != pg.URL && !s.tooLong(pg.Canonical) {
		support.AddProperty(ctx, sess, urlent, semantics.CanonicalProperty, pg.Canonical, src)
	}
	for _, f := range pg.Forms {
		if f.Action == "" || s.tooLong(f.Action) {
			continue
		}
		support.AddProperty(ctx, sess, urlent, semantics.FormProperty, f.Method+" "+f.Action, src)
		if f.Password {
			support.AddProperty(ctx, sess, urlent, semantics.LoginFormProperty, f.Action, src)
		}
	}
	// a script from another registered domain loaded without an integrity
	// hash; one of the site's own is the site's to change
	for _, raw := range pg.Unpinned {
		if addr, outside := s.scriptAddress(raw); outside && !s.tooLong(addr) {
			support.AddProperty(ctx, sess, urlent, semantics.UnpinnedScriptProperty, addr, src)
		}
	}
	s.contacts(ctx, fent, pg)
	s.subprocessors(ctx, urlent, pg)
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
		s.noteScript(l)
	}
	return true
}

// contacts records the contact details a page gives, as what its File
// contains: the email addresses of its mailto: links and of its text, when
// their domain is in scope, and the phone numbers of its tel: links, at most
// max_contacts of each. A number without a country code is read in the
// region docmeta.PhoneRegion gives for the host.
func (s *store) contacts(ctx context.Context, fent *dbt.Entity, pg Page) {
	sess, src, limit := s.e.Session, s.p.source, s.p.rules.MaxContacts

	n := 0
	seen := map[string]bool{}
	addrs := append(append([]string{}, pg.Emails...), support.ExtractEmailsFromString(string(pg.Body))...)
	for _, addr := range addrs {
		addr = strings.ToLower(strings.TrimSpace(addr))
		_, domain, ok := strings.Cut(addr, "@")
		if !ok || seen[addr] || n >= limit || !s.inScope(domain) {
			continue
		}
		seen[addr] = true
		if ent := support.LinkEmail(ctx, sess, fent, "contains", addr, src); ent != nil {
			s.emails[ent.ID] = ent
			n++
		}
	}

	n = 0
	region := docmeta.PhoneRegion(s.host)
	for _, raw := range pg.Phones {
		if n >= limit {
			break
		}
		r := region
		if strings.HasPrefix(raw, "+") {
			r = ""
		}
		ph := support.PhoneToOAMPhone(raw, "", r)
		if ph == nil || seen[ph.E164] {
			continue
		}
		seen[ph.E164] = true
		if ph.Type == "" {
			ph.Type = oamcon.PhoneTypeRegular
		}
		if support.LinkAsset(ctx, sess, fent, "contains", ph, src) != nil {
			if !s.numbers[ph.E164] {
				s.numbers[ph.E164] = true
				s.phones++
			}
			n++
		}
	}
}

// scriptAddress is a script's address as it is stored, and whether another
// registered domain than the site's serves it. Such a script is stored
// without its query: a browser loads advertising and analytics scripts with
// the time and the visitor in it, which would be another script on each page
// and in each crawl.
func (s *store) scriptAddress(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return raw, false
	}
	if graph.RegisteredDomain(strings.ToLower(u.Hostname())) == graph.RegisteredDomain(s.host) {
		return raw, false
	}
	u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = "", false, "", ""
	return u.String(), true
}

// script records a script the page loads as a File of the script media type
// (File --contains--> File), so a page's dependencies are told apart from its
// links. A host in scope it is served from, found for the first time, is
// linked as a host the page names (File --contains--> FQDN) and dispatched.
func (s *store) script(ctx context.Context, fent *dbt.Entity, raw string) {
	raw, _ = s.scriptAddress(raw)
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
		support.AddProperty(ctx, s.e.Session, ent, semantics.SameSiteProperty, first, s.p.source)
	}
}

// response stores an answer's status and kept headers on its URL, linked to
// host, and returns the URL's entity, or nil when it was not stored.
func (s *store) response(ctx context.Context, raw, host string, status int, header map[string][]string) *dbt.Entity {
	s.answers++
	urlent := support.StoreHostFile(ctx, s.e.Session, raw, host, s.p.source)
	if urlent != nil {
		_, err := s.e.Session.DB().CreateEntityProperty(ctx, urlent, &oamurl.HTTPResponseProperty{StatusCode: status,
			Headers: support.KeptHeaders(header, s.p.volatile, s.p.rules), DataSource: s.p.source.Name})
		support.WriteFailed(s.e.Session, "response property", err)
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

// redirect records where a page answered with a redirect sends clients (URL
// --redirects_to--> URL), joined to its host (URL --domain--> FQDN), as the
// HTTP probe records a service's redirect: another registered domain the
// organization's pages send visitors to, or that forwards to them, is
// evidence about who owns it. A host in scope found for the first time is
// dispatched.
func (s *store) redirect(ctx context.Context, urlent *dbt.Entity, pg Page) {
	base, err := url.Parse(pg.URL)
	if err != nil {
		return
	}
	var loc string
	for k, vs := range pg.Headers {
		if !strings.EqualFold(k, "Location") {
			continue
		}
		for _, v := range vs {
			if loc = resolve(base, v); loc != "" {
				break
			}
		}
	}
	if loc == "" || loc == pg.URL || s.tooLong(loc) {
		return
	}
	u := support.RawURLToOAM(loc)
	if u == nil {
		return
	}
	sess, src := s.e.Session, s.p.source
	ent := support.LinkAsset(ctx, sess, urlent, "redirects_to", u, src)
	host := strings.ToLower(u.Host)
	if ent == nil || host == "" || net.ParseIP(host) != nil {
		return
	}
	s.redirects++
	fq := support.LinkAsset(ctx, sess, ent, "domain", &oamdns.FQDN{Name: host}, src)
	if _, known := s.hosts[host]; fq != nil && host != s.host && !known && s.inScope(host) {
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

	emails := make([]*dbt.Entity, 0, len(s.emails))
	for _, ent := range s.emails {
		emails = append(emails, ent)
	}
	support.ProcessEmailsWithSource(s.e, emails, s.p.source)

	for raw, ent := range s.docs {
		_ = s.e.Dispatcher.DispatchEvent(&et.Event{Name: raw, Entity: ent, Session: s.e.Session})
	}
}
