// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/semantics"
)

// webScriptExamples bounds the example script URLs kept per source
// (lens.json crawled.script_examples).
func webScriptExamples() int { return loadLensRules().Crawled.ScriptExamples }

// WebScriptSource is one outside registered domain the subject's pages load
// scripts from: code that runs in the subject's pages but that another party
// serves, and can change.
type WebScriptSource struct {
	Domain string `json:"domain"`
	// Hosts are the names the scripts are served from; Scripts are example
	// script URLs.
	Hosts   []string `json:"hosts"`
	Scripts []string `json:"scripts"`
	// Pages counts the subject's crawled pages that load one; Sites are the
	// subject's hosts those pages are on.
	Pages int      `json:"pages"`
	Sites []string `json:"sites"`
	// Plaintext reports a script loaded over plain HTTP, which anyone on the
	// network path can replace.
	Plaintext bool `json:"plaintext,omitempty"`
	// Unpinned counts the pages that load one of its scripts without an
	// integrity hash (Subresource Integrity), so a changed script runs
	// unnoticed.
	Unpinned int `json:"unpinned,omitempty"`
}

// thirdPartyScripts reads the scripts the crawled pages of the subject's own
// hosts load (URL --file--> File --contains--> File of the crawler's script
// type) and groups those served from outside registered domains by domain,
// most pages first. A host that is an alias into another registered domain
// (a CDN or web firewall in front of the site, such as www CNAMEd to the
// CDN's name) is read like any other: the scripts its pages load are the
// site's dependencies whoever serves them. It makes no requests, and brings
// no script host into the footprint.
func thirdPartyScripts(ctx context.Context, g graph.Graph, s *scope) []WebScriptSource {
	scriptType := semantics.Crawler().ScriptType
	sources := map[string]*WebScriptSource{}
	pages := map[string]map[string]bool{}
	unpinned := map[string]map[string]bool{}

	for _, page := range crawledPages(ctx, g, s) {
		// the scripts the page loads without an integrity hash, read once it
		// loads an outside one
		var bare []string
		read := false
		items, err := g.Edges(ctx, page.file, "out", "contains", time.Time{})
		if err != nil {
			continue
		}
		for _, ie := range items {
			f, err := g.GetAsset(ctx, ie.ToID)
			if err != nil || f.Type != "File" || graph.ContentString(f, "type") != scriptType {
				continue
			}
			raw := graph.ContentString(f, "url")
			u, err := url.Parse(raw)
			if err != nil {
				continue
			}
			name := strings.ToLower(u.Hostname())
			dom := graph.RegisteredDomain(name)
			if dom == "" || s.ownDomains[dom] {
				continue
			}

			src := sources[dom]
			if src == nil {
				src = &WebScriptSource{Domain: dom}
				sources[dom] = src
				pages[dom] = map[string]bool{}
			}
			graph.AddUnique(&src.Hosts, name)
			graph.AddUnique(&src.Sites, page.site)
			if len(src.Scripts) < webScriptExamples() {
				graph.AddUnique(&src.Scripts, raw)
			}
			if strings.EqualFold(u.Scheme, "http") {
				src.Plaintext = true
			}
			pages[dom][page.file] = true
			if !read {
				r, _ := urlResponse(ctx, g, graph.Asset{ID: page.url})
				bare, read = r.Unpinned, true
			}
			if slices.Contains(bare, raw) {
				if unpinned[dom] == nil {
					unpinned[dom] = map[string]bool{}
				}
				unpinned[dom][page.file] = true
			}
		}
	}

	out := make([]WebScriptSource, 0, len(sources))
	for dom, src := range sources {
		src.Pages = len(pages[dom])
		src.Unpinned = len(unpinned[dom])
		sort.Strings(src.Hosts)
		sort.Strings(src.Sites)
		sort.Strings(src.Scripts)
		out = append(out, *src)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Pages != out[j].Pages {
			return out[i].Pages > out[j].Pages
		}
		return out[i].Domain < out[j].Domain
	})
	return out
}

// crawledPage is a page the crawler read on a host, by its URL's and its
// file's ID.
type crawledPage struct {
	site, url, file string
}

// crawledPages lists the pages read on the subject's own hosts, up to
// crawledPagesPerHost URLs of each, and has a cached graph read what they
// hold in that order.
func crawledPages(ctx context.Context, g graph.Graph, s *scope) []crawledPage {
	var urls []crawledPage
	var ids []string
	for _, id := range s.order {
		host := s.owned[id]
		if host.Type != "FQDN" {
			continue
		}
		found, err := g.Edges(ctx, host.ID, "in", "domain", time.Time{})
		if err != nil {
			continue
		}
		for _, e := range found[:min(crawledPagesPerHost(), len(found))] {
			urls = append(urls, crawledPage{site: graph.FQDNName(host), url: e.FromID})
			ids = append(ids, e.FromID)
		}
	}

	graph.ReadInOrder(g, ids)
	var out []crawledPage
	ids = nil
	for _, u := range urls {
		files, err := g.Edges(ctx, u.url, "out", "file", time.Time{})
		if err != nil {
			continue
		}
		for _, e := range files {
			out = append(out, crawledPage{site: u.site, url: u.url, file: e.ToID})
			ids = append(ids, e.ToID)
		}
	}
	graph.ReadInOrder(g, ids)
	return out
}

// WebSameSite is a site that other names of the subject serve too: catch-all
// virtual hosts whose home page the crawler found to repeat the site's, and
// read no further.
type WebSameSite struct {
	Site  string   `json:"site"`
	Hosts []string `json:"hosts"`
}

// sameSites groups the subject's hosts whose crawled home page repeats
// another host's site (the crawler's same_site_as property) by that site.
func sameSites(ctx context.Context, g graph.Graph, s *scope) []WebSameSite {
	s.lookUpHostFiles([]string{"/"})
	by := map[string][]string{}
	for _, id := range s.order {
		host := s.owned[id]
		if host.Type != "FQDN" || ctx.Err() != nil {
			continue
		}
		for _, u := range hostFiles(ctx, g, host, []string{"/"}) {
			if r, ok := urlResponse(ctx, g, u); ok && r.SameAs != "" {
				hosts := by[r.SameAs]
				graph.AddUnique(&hosts, graph.FQDNName(host))
				by[r.SameAs] = hosts
			}
		}
	}
	out := make([]WebSameSite, 0, len(by))
	for site, hosts := range by {
		sort.Strings(hosts)
		out = append(out, WebSameSite{Site: site, Hosts: hosts})
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i].Hosts) != len(out[j].Hosts) {
			return len(out[i].Hosts) > len(out[j].Hosts)
		}
		return out[i].Site < out[j].Site
	})
	return out
}

// WebStatusPage is a host of the subject that serves its status page, and
// the components the page reports.
type WebStatusPage struct {
	Host       string   `json:"host"`
	Components []string `json:"components"`
}

// statusPages lists the subject's hosts whose home page URL keeps the
// components a status page reports (the Statuspage reader's
// status_component properties), by host.
func statusPages(ctx context.Context, g graph.Graph, s *scope) []WebStatusPage {
	s.lookUpHostFiles([]string{"/"})
	var out []WebStatusPage
	for _, id := range s.order {
		host := s.owned[id]
		if host.Type != "FQDN" || ctx.Err() != nil {
			continue
		}
		for _, u := range hostFiles(ctx, g, host, []string{"/"}) {
			ev, err := g.Evidence(ctx, u.ID, declaredMax)
			if err != nil {
				continue
			}
			if names := propertyValues(ev, semantics.StatusComponentProperty); len(names) > 0 {
				sort.Strings(names)
				out = append(out, WebStatusPage{Host: graph.FQDNName(host), Components: names})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}
