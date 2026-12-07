// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// homepageLabelMin is the shortest own-domain label a linked domain's label
// is matched against: a shorter one is contained in too many names.
const homepageLabelMin = 4

// homepageURLs are the homepage URLs of a domain, as the crawl and the web
// archive store them.
func homepageURLs(domain string) []string {
	return []string{"https://" + domain + "/", "http://" + domain + "/", "https://www." + domain + "/",
		"http://www." + domain + "/"}
}

// homepageLinkPivot adds the other registered domains the homepage of one of
// the organization's domains links to (URL --file--> File --contains-->
// URL), whether the crawl read the page or a web archive captured it, when
// the linked domain's label carries the own domain's label: an athletics or
// alumni site named after the institution. A homepage also links sponsors,
// networks and vendors, so a domain not named after the organization is not
// counted at all, and this one signal never admits a domain on its own.
func homepageLinkPivot(ctx context.Context, g graph.Graph, ownApexes, ownDomains []string,
	add func(string, string, string, ...graph.WitnessEdge)) {
	resolver, ok := g.(graph.AssetResolver)
	if !ok {
		return
	}
	for _, apexID := range ownApexes {
		apex, err := g.GetAsset(ctx, apexID)
		if err != nil {
			continue
		}
		name := graph.FQDNName(apex)
		label := domainLabel(name)
		if utf8.RuneCountInString(label) < homepageLabelMin {
			continue
		}
		for _, home := range homepageURLs(name) {
			res, err := resolver.ResolveAsset(ctx, graph.AssetSelector{Type: "URL", Field: "url", Value: home}, 2)
			if err != nil || len(res.Candidates) == 0 {
				continue
			}
			homepageLinks(ctx, g, res.Candidates[0].Asset.ID, label, ownDomains, add)
		}
	}
}

// homepageLinks adds the domains named after label that one homepage's files
// link to.
func homepageLinks(ctx context.Context, g graph.Graph, homeID, label string, ownDomains []string,
	add func(string, string, string, ...graph.WitnessEdge)) {
	files, err := g.Edges(ctx, homeID, "out", "file", time.Time{})
	if err != nil {
		return
	}
	for _, fe := range files {
		links, err := g.Edges(ctx, fe.ToID, "out", "contains", time.Time{})
		if err != nil {
			continue
		}
		for _, le := range links {
			target, err := g.GetAsset(ctx, le.ToID)
			if err != nil || target.Type != "URL" {
				continue
			}
			host := strings.ToLower(graph.ContentString(target, "host"))
			cand := graph.RegisteredDomain(host)
			if cand == "" || withinAny(host, ownDomains) || !publisherHost(host) ||
				!strings.Contains(domainLabel(cand), label) {
				continue
			}
			add(cand, SigHomepageLinkNamed, "linked from the organization's homepage and named after it",
				witnessOf(fe, "URL", "File"), witnessOf(le, "File", "URL"))
		}
	}
}
