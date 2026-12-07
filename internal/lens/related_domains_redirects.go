// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// Redirects (Service or crawled page --redirects_to--> URL, the target URL
// joined to its host by domain) are evidence both ways. A domain whose site
// forwards to one of the organization's hosts speaks for itself, and is
// usually one the organization holds (a typo, campaign, brand or legacy
// domain): SigRedirectsIn, strong. A domain the organization's own site
// sends visitors to is the organization speaking, often to a site of its
// own but also to a vendor's sign-in, payment or ticketing page:
// SigRedirectsOut, supporting, and counted only for a whole site that
// moved: a host's home page redirecting to the other domain's apex or www
// home page. A vendor's tenant host (zoom.example.edu redirecting to
// example.zoom.us) or a deep link into a vendor's application is not one;
// in the first live run every outbound redirect was. A host that redirects
// to, or is redirected
// to from, more registered domains than the signal's hub limit is a
// shortener, an aggregator or a shared service, and a shared platform's or
// an identity provider's host is never read.

// redirectPages is how many of a host's pages (URL --domain--> FQDN) are
// read for redirects.
const redirectPages = 200

// hostRedirect is one stored redirect between a host and another: the other
// host's name and ID, and the edges that witness it.
type hostRedirect struct {
	host    string
	hostID  string
	witness []graph.WitnessEdge
	// fromHome and toHome report that the redirect is from a home page (a
	// service's answer, or a URL without a path) and to one
	fromHome, toHome bool
}

// redirectPivot adds the registered domains whose sites redirect to the
// organization's own hosts, and those its own hosts redirect to.
func redirectPivot(ctx context.Context, g graph.Graph, ownApexes, ownDomains []string, in, out hubCheck,
	add func(string, string, string, ...graph.WitnessEdge)) {
	for _, apexID := range ownApexes {
		for _, hostID := range apexHosts(ctx, g, apexID) {
			host, err := g.GetAsset(ctx, hostID)
			if err != nil || aliasTarget(ctx, g, host) != "" {
				continue
			}
			for _, r := range hostRedirects(ctx, g, hostID, true) {
				apex := graph.RegisteredDomain(r.host)
				if apex == "" || withinAny(r.host, ownDomains) || redirectPlatform(r.host) ||
					fanned(ctx, g, r, false, in) {
					continue
				}
				add(apex, SigRedirectsIn, "its site redirects to the organization's", r.witness...)
			}
			for _, r := range hostRedirects(ctx, g, hostID, false) {
				apex := graph.RegisteredDomain(r.host)
				if apex == "" || !siteMoved(r, apex) || withinAny(r.host, ownDomains) || redirectPlatform(r.host) ||
					fanned(ctx, g, r, true, out) {
					continue
				}
				add(apex, SigRedirectsOut, "the organization's site redirects to it", r.witness...)
			}
		}
	}
}

// siteMoved reports whether a redirect out of the organization's host is a
// whole site moving to another domain: its home page to the apex's or its
// www name's home page.
func siteMoved(r hostRedirect, apex string) bool {
	return r.fromHome && r.toHome && (r.host == apex || r.host == "www."+apex)
}

// homePage reports whether a URL is a home page: no path but /, no query.
func homePage(u graph.Asset) bool {
	raw := graph.ContentString(u, "url")
	if strings.Contains(raw, "?") {
		return false
	}
	p := graph.ContentString(u, "path")
	return p == "" || p == "/"
}

// redirectPlatform reports whether host is a shared platform's or an
// identity provider's, whose redirects say nothing about one owner.
func redirectPlatform(host string) bool {
	if SharedPlatformHost(host) {
		return true
	}
	_, idp := semantics.IdentityProviderFor(host)
	return idp
}

// fanned reports whether the other host of r redirects to (from, false) or
// is redirected to from (true) more registered domains than the hub allows,
// recording it when it is.
func fanned(ctx context.Context, g graph.Graph, r hostRedirect, from bool, hub hubCheck) bool {
	apexes := map[string]bool{}
	for _, o := range hostRedirects(ctx, g, r.hostID, from) {
		if apex := graph.RegisteredDomain(o.host); apex != "" {
			apexes[apex] = true
		}
		if hub.exceeded(len(apexes), false) {
			hub.record(r.host, len(apexes), true)
			return true
		}
	}
	return false
}

// hostRedirects returns the stored redirects between the host and other
// hosts: those into it (in), from a service or a page on another host to a
// URL on it, or those out of it, from a service or a page on it.
func hostRedirects(ctx context.Context, g graph.Graph, hostID string, in bool) []hostRedirect {
	var out []hostRedirect
	pages, err := g.Edges(ctx, hostID, "in", "domain", time.Time{})
	if err == nil {
		if len(pages) > redirectPages {
			pages = pages[:redirectPages]
		}
		redirecting := redirectingPages(ctx, g, pages, in)
		for _, pe := range pages {
			if redirecting != nil && !redirecting[pe.FromID] {
				continue
			}
			pageW := witnessOf(pe, "URL", "FQDN")
			if in {
				out = append(out, redirectsInto(ctx, g, hostID, pe.FromID, pageW)...)
				continue
			}
			out = append(out, redirectsFrom(ctx, g, hostID, pe.FromID, "URL", pageW)...)
		}
	}
	if in {
		return out
	}
	if ports, err := g.Edges(ctx, hostID, "out", "port", time.Time{}); err == nil {
		for _, pe := range ports {
			out = append(out, redirectsFrom(ctx, g, hostID, pe.ToID, "Service", witnessOf(pe, "FQDN", "Service"))...)
		}
	}
	return out
}

// redirectingPages returns, read for all the pages at once, which of the
// host's pages (the FromIDs of its domain edges) a redirect leaves (or, in,
// enters), so a page with none costs no read of its own: nearly every page
// of a crawled site has none. It returns nil when the read fails, and then
// every page is read alone.
func redirectingPages(ctx context.Context, g graph.Graph, pages []graph.Relation, in bool) map[string]bool {
	if len(pages) == 0 {
		return nil
	}
	ids := make([]string, 0, len(pages))
	for _, pe := range pages {
		ids = append(ids, pe.FromID)
	}
	steps := []graph.Step{{FromType: "URL", Label: "redirects_to", RelationType: "SimpleRelation", ToType: "URL",
		Forward: !in}}
	if in {
		steps = append(steps, graph.Step{FromType: "Service", Label: "redirects_to", RelationType: "SimpleRelation",
			ToType: "URL"})
	}
	edges, err := graph.StepsFrom(ctx, g, ids, steps)
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	for _, e := range edges {
		if in {
			out[e.ToID] = true
		} else {
			out[e.FromID] = true
		}
	}
	return out
}

// redirectsFrom returns where a service or a page of the host redirects,
// on other hosts.
func redirectsFrom(ctx context.Context, g graph.Graph, hostID, fromID, fromType string,
	lead graph.WitnessEdge) []hostRedirect {
	var out []hostRedirect
	targets, err := g.Edges(ctx, fromID, "out", "redirects_to", time.Time{})
	if err != nil {
		return nil
	}
	// a service's answer is its home page's
	fromHome := fromType == "Service"
	if !fromHome {
		if page, err := g.GetAsset(ctx, fromID); err == nil {
			fromHome = homePage(page)
		}
	}
	for _, te := range targets {
		hosts, err := g.Edges(ctx, te.ToID, "out", "domain", time.Time{})
		if err != nil {
			continue
		}
		toHome := false
		if target, err := g.GetAsset(ctx, te.ToID); err == nil {
			toHome = homePage(target)
		}
		for _, he := range hosts {
			if he.ToID == hostID {
				continue
			}
			if r, ok := redirectTo(ctx, g, he.ToID, lead, witnessOf(te, fromType, "URL"),
				witnessOf(he, "URL", "FQDN")); ok {
				r.fromHome, r.toHome = fromHome, toHome
				out = append(out, r)
			}
		}
	}
	return out
}

// redirectsInto returns the services and pages on other hosts that redirect
// to a page of the host.
func redirectsInto(ctx context.Context, g graph.Graph, hostID, pageID string, lead graph.WitnessEdge) []hostRedirect {
	var out []hostRedirect
	sources, err := g.Edges(ctx, pageID, "in", "redirects_to", time.Time{})
	if err != nil {
		return nil
	}
	for _, se := range sources {
		src, err := g.GetAsset(ctx, se.FromID)
		if err != nil {
			continue
		}
		switch src.Type {
		case "URL":
			hosts, err := g.Edges(ctx, src.ID, "out", "domain", time.Time{})
			if err != nil {
				continue
			}
			for _, he := range hosts {
				if he.ToID == hostID {
					continue
				}
				if r, ok := redirectTo(ctx, g, he.ToID, witnessOf(he, "URL", "FQDN"),
					witnessOf(se, "URL", "URL"), lead); ok {
					out = append(out, r)
				}
			}
		case "Service":
			hosts, err := g.Edges(ctx, src.ID, "in", "port", time.Time{})
			if err != nil {
				continue
			}
			for _, he := range hosts {
				if he.FromID == hostID {
					continue
				}
				if r, ok := redirectTo(ctx, g, he.FromID, witnessOf(he, "FQDN", "Service"),
					witnessOf(se, "Service", "URL"), lead); ok {
					out = append(out, r)
				}
			}
		}
	}
	return out
}

// redirectTo is the redirect whose other host is the FQDN with id, or false
// when it is no FQDN.
func redirectTo(ctx context.Context, g graph.Graph, id string, witness ...graph.WitnessEdge) (hostRedirect, bool) {
	a, err := g.GetAsset(ctx, id)
	if err != nil || a.Type != "FQDN" {
		return hostRedirect{}, false
	}
	name := graph.FQDNName(a)
	if name == "" {
		return hostRedirect{}, false
	}
	return hostRedirect{host: name, hostID: id, witness: witness}, true
}
