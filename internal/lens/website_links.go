// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// websitePageProperty is the edge property a collector sets on an
// Organization --website--> URL relation for a page that is not the
// organization's home page: what the page is (an office's page of a
// college's IPEDS record).
const websitePageProperty = "website_page"

// languageRoot is a site's front page in one language: /en, /en-us/.
var languageRoot = regexp.MustCompile(`^/[a-z]{2}(-[a-z]{2})?/?$`)

// websiteLink is one Organization --website--> URL relation as the
// official-website signals read it.
type websiteLink struct {
	edge graph.Relation
	url  graph.Asset
	// page says what the URL is when it is not a site's front page: what a
	// collector marked it as, or its path; empty for a front page.
	page string
}

// readWebsiteLink reads the URL a website relation points at, and whether
// it is a site's front page.
func readWebsiteLink(ctx context.Context, g graph.Graph, er graph.EdgeEvidenceReader,
	we graph.Relation) (websiteLink, bool) {
	u, err := g.GetAsset(ctx, we.ToID)
	if err != nil {
		return websiteLink{}, false
	}
	link := websiteLink{edge: we, url: u}
	if er != nil {
		if ev, err := er.EdgeEvidence(ctx, we.ID, 20); err == nil {
			if v := propertyValues(ev, websitePageProperty); len(v) > 0 {
				link.page = v[0]
				return link, true
			}
		}
	}
	if p := urlPath(u); p != "" && p != "/" && !languageRoot.MatchString(strings.ToLower(p)) {
		link.page = p
	}
	return link, true
}

// urlPath is a URL asset's path: its stored path, or the path of its URL.
func urlPath(u graph.Asset) string {
	if p := graph.ContentString(u, "path"); p != "" {
		return p
	}
	if parsed, err := url.Parse(urlString(u)); err == nil {
		return parsed.Path
	}
	return ""
}

// sharedWebsiteHost reports why a website host is a shared service rather
// than the organization's: listed in shared_web_services.json, or listed as
// the website of more organizations than the hub allows. It records the
// host in skips when it is. own are the organization's own domains: a
// service on one of them is the organization's own.
func sharedWebsiteHost(ctx context.Context, g graph.Graph, hostID, host string, own []string,
	hub hubCheck) bool {
	if e, ok := semantics.SharedWebService(host); ok {
		apex := graph.RegisteredDomain(e.Host)
		for _, d := range own {
			if d == apex {
				return false
			}
		}
		if hub.skips != nil {
			hub.skips.add(HubSkip{Value: host, Kind: "website host", Listed: e.What})
		}
		return true
	}
	holders, more := websiteHostOrgs(ctx, g, hostID, hub.rule.Limit)
	return hub.over(host, holders, more)
}

// websiteHostOrgs counts the organizations that list a URL on a host as
// their website, reading at most websiteScan URLs; more reports that more
// than limit were found and the count stopped.
func websiteHostOrgs(ctx context.Context, g graph.Graph, hostID string, limit int) (int, bool) {
	urls, err := g.Edges(ctx, hostID, "in", "domain", time.Time{})
	if err != nil {
		return 0, false
	}
	orgs := map[string]bool{}
	for i, ue := range urls {
		if i >= websiteScan {
			break
		}
		sites, err := g.Edges(ctx, ue.FromID, "in", "website", time.Time{})
		if err != nil {
			continue
		}
		for _, se := range sites {
			if o, err := g.GetAsset(ctx, se.FromID); err == nil && o.Type == "Organization" {
				orgs[o.ID] = true
			}
		}
		if len(orgs) > limit {
			return len(orgs), true
		}
	}
	return len(orgs), false
}
