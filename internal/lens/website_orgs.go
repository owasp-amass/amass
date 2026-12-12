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

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/registrant"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// websiteScan bounds the URLs of a domain read for official websites when
// the graph cannot look a URL up by its address.
const websiteScan = 256

// WebsiteTie is an organization that publishes a domain as its official
// website (Organization --website--> URL), as a curated source such as
// Wikidata records it.
type WebsiteTie struct {
	Org  graph.Asset
	URL  string
	Edge graph.Relation
}

// WebsiteOrganizations returns the organizations that publish a domain, a
// FQDN asset, as their official website: an Organization --website--> URL
// whose host is the domain or its www name. A domain whose registrant is
// redacted names no organization in its registration; its official website
// still does, and the engine anchors its scope expansion on it. Privacy
// proxies and placeholder organizations are left out. Read-only; ordered
// by organization ID.
func WebsiteOrganizations(ctx context.Context, g graph.Graph, domain graph.Asset) []WebsiteTie {
	name := strings.ToLower(strings.TrimSuffix(graph.FQDNName(domain), "."))
	if name == "" {
		return nil
	}

	var urls []graph.Asset
	seen := map[string]bool{}
	keep := func(u graph.Asset) {
		if u.Type == "URL" && !seen[u.ID] && siteOf(u, name) {
			seen[u.ID] = true
			urls = append(urls, u)
		}
	}
	if resolver, ok := g.(graph.AssetResolver); ok {
		for _, host := range []string{name, "www." + name} {
			for _, scheme := range []string{"https://", "http://"} {
				for _, path := range []string{"/", ""} {
					res, err := resolver.ResolveAsset(ctx, graph.AssetSelector{Type: "URL", Field: "url",
						Value: scheme + host + path}, 2)
					if err != nil {
						continue
					}
					for _, c := range res.Candidates {
						keep(c.Asset)
					}
				}
			}
		}
	} else if edges, err := g.Edges(ctx, domain.ID, "in", "domain", time.Time{}); err == nil {
		for i, e := range edges {
			if i >= websiteScan {
				break
			}
			if u, err := g.GetAsset(ctx, e.FromID); err == nil {
				keep(u)
			}
		}
	}

	var ties []WebsiteTie
	for _, u := range urls {
		edges, err := g.Edges(ctx, u.ID, "in", "website", time.Time{})
		if err != nil {
			continue
		}
		for _, e := range edges {
			o, err := g.GetAsset(ctx, e.FromID)
			if err != nil || o.Type != "Organization" || graph.IsPlaceholder(o) {
				continue
			}
			oname := graph.ContentString(o, "name")
			if oname == "" || registrant.IsPrivacyProxyName(oname) || semantics.IsPlaceholderOrganization(oname) {
				continue
			}
			if slices.ContainsFunc(ties, func(t WebsiteTie) bool { return t.Org.ID == o.ID }) {
				continue
			}
			ties = append(ties, WebsiteTie{Org: o, URL: urlString(u), Edge: e})
		}
	}
	sort.Slice(ties, func(i, j int) bool { return ties[i].Org.ID < ties[j].Org.ID })

	return ties
}

// websiteDomains are the registered domains of an organization's official
// websites (Organization --website--> URL --domain--> FQDN), sorted: a
// site's front page only, never a page it lists, nor a host of a service
// that hosts pages for many organizations (sharedWebsiteHost).
func websiteDomains(ctx context.Context, g graph.Graph, orgID string) []string {
	sites, err := g.Edges(ctx, orgID, "out", "website", time.Time{})
	if err != nil {
		return nil
	}

	er, _ := g.(graph.EdgeEvidenceReader)
	hub := signalHub(ctx, g, relatedHub(SigOfficialWebsite), graph.HubSource{}, "website host", nil)
	var out []string
	for _, we := range sites {
		if link, ok := readWebsiteLink(ctx, g, er, we); !ok || link.page != "" {
			continue
		}
		doms, err := g.Edges(ctx, we.ToID, "out", "domain", time.Time{})
		if err != nil {
			continue
		}
		for _, de := range doms {
			fq, err := g.GetAsset(ctx, de.ToID)
			if err != nil {
				continue
			}
			host := graph.FQDNName(fq)
			if sharedWebsiteHost(ctx, g, fq.ID, host, nil, hub) {
				continue
			}
			if apex := graph.RegisteredDomain(host); apex != "" && !slices.Contains(out, apex) {
				out = append(out, apex)
			}
		}
	}
	sort.Strings(out)

	return out
}

// siteOf reports whether a URL is on the domain or its www name.
func siteOf(u graph.Asset, domain string) bool {
	host := graph.ContentString(u, "host")
	if host == "" {
		if p, err := url.Parse(urlString(u)); err == nil {
			host = p.Hostname()
		}
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))

	return host == domain || host == "www."+domain
}

// urlString is a URL asset's address.
func urlString(u graph.Asset) string {
	if s := graph.ContentString(u, "url"); s != "" {
		return s
	}
	return u.Key
}
