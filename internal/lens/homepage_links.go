// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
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

// Site pages: a domain named after the organization that many of its own
// pages link to, as a site-wide menu or footer links an athletics or alumni
// site, also when the homepage does not (a homepage redesigned, or not
// crawled).
const (
	// sitePagesPerHost is the most pages of one own host whose links are
	// read.
	sitePagesPerHost = 200
	// sitePagesMax is the most pages read across the organization's hosts.
	sitePagesMax = 2000
	// siteLinkMinPages is how many distinct own pages must link a domain
	// for the site signal: one page can link anything, a menu links from
	// every page.
	siteLinkMinPages = 3
)

// siteLinkPivot adds the other registered domains named after one of the
// organization's domains that at least siteLinkMinPages of its crawled
// pages link to (URL --file--> File --contains--> URL), read in step reads
// for all the pages at once.
func siteLinkPivot(ctx context.Context, g graph.Graph, ownApexes, ownDomains []string,
	add func(string, string, string, ...graph.WitnessEdge)) {
	for _, apexID := range ownApexes {
		apex, err := g.GetAsset(ctx, apexID)
		if err != nil {
			continue
		}
		label := domainLabel(graph.FQDNName(apex))
		if utf8.RuneCountInString(label) < homepageLabelMin {
			continue
		}
		pages := ownPages(ctx, g, apexID)
		if len(pages) == 0 {
			continue
		}
		siteLinks(ctx, g, pages, label, ownDomains, add)
	}
}

// ownPages are up to sitePagesMax pages (URLs) on the apex and the names
// below it, at most sitePagesPerHost of each.
func ownPages(ctx context.Context, g graph.Graph, apexID string) []string {
	hosts := []string{apexID}
	if nodes, err := g.Edges(ctx, apexID, "out", "node", time.Time{}); err == nil {
		for _, n := range nodes {
			hosts = append(hosts, n.ToID)
		}
	}
	var pages []string
	for _, h := range hosts {
		if len(pages) >= sitePagesMax {
			break
		}
		for _, pe := range firstEdges(ctx, g, h, "in", "domain", sitePagesPerHost) {
			pages = append(pages, pe.FromID)
		}
	}
	if len(pages) > sitePagesMax {
		pages = pages[:sitePagesMax]
	}
	return pages
}

// firstEdges reads at most limit edges of an asset, in one bounded read
// when the graph has one.
func firstEdges(ctx context.Context, g graph.Graph, id, dir, label string, limit int) []graph.Relation {
	if b, ok := g.(graph.BoundedGraph); ok {
		edges, _, err := b.EdgesLimited(ctx, id, dir, label, time.Time{}, min(limit, graph.MaxEdgeRead))
		if err != nil {
			return nil
		}
		return edges
	}
	edges, err := g.Edges(ctx, id, dir, label, time.Time{})
	if err != nil {
		return nil
	}
	if len(edges) > limit {
		edges = edges[:limit]
	}
	return edges
}

// siteLinks adds the domains named after label that at least
// siteLinkMinPages of the pages link to.
func siteLinks(ctx context.Context, g graph.Graph, pages []string, label string, ownDomains []string,
	add func(string, string, string, ...graph.WitnessEdge)) {
	fileEdges, err := graph.StepsFrom(ctx, g, pages, []graph.Step{{FromType: "URL", Label: "file",
		RelationType: "SimpleRelation", ToType: "File", Forward: true}})
	if err != nil || len(fileEdges) == 0 {
		return
	}
	pageOf := map[string]graph.Relation{}
	files := make([]string, 0, len(fileEdges))
	for _, fe := range fileEdges {
		if _, ok := pageOf[fe.ToID]; !ok {
			pageOf[fe.ToID] = fe
			files = append(files, fe.ToID)
		}
	}
	linkEdges, err := graph.StepsFrom(ctx, g, files, []graph.Step{{FromType: "File", Label: "contains",
		RelationType: "SimpleRelation", ToType: "URL", Forward: true}})
	if err != nil {
		return
	}
	var targetIDs []string
	for _, le := range linkEdges {
		targetIDs = append(targetIDs, le.ToID)
	}
	read, _ := graph.AssetsByID(ctx, g, targetIDs)

	type tally struct {
		pages  map[string]bool
		fileW  graph.WitnessEdge
		linkW  graph.WitnessEdge
		domain string
	}
	found := map[string]*tally{}
	var order []string
	for _, le := range linkEdges {
		target, err := graph.AssetFrom(ctx, g, read, le.ToID)
		if err != nil || target.Type != "URL" {
			continue
		}
		host := strings.ToLower(graph.ContentString(target, "host"))
		cand := graph.RegisteredDomain(host)
		if cand == "" || withinAny(host, ownDomains) || !publisherHost(host) ||
			!strings.Contains(domainLabel(cand), label) {
			continue
		}
		fe := pageOf[le.FromID]
		t, ok := found[cand]
		if !ok {
			t = &tally{pages: map[string]bool{}, fileW: witnessOf(fe, "URL", "File"),
				linkW: witnessOf(le, "File", "URL"), domain: cand}
			found[cand] = t
			order = append(order, cand)
		}
		t.pages[fe.FromID] = true
	}
	for _, cand := range order {
		if t := found[cand]; len(t.pages) >= siteLinkMinPages {
			add(cand, SigSiteLinkNamed, fmt.Sprintf("linked from %d of the organization's pages and named after it",
				len(t.pages)), t.fileW, t.linkW)
		}
	}
}

// linksBack adds, to each candidate already found, that its own homepage
// links to one of the organization's domains (URL --file--> File --contains-->
// URL), as the crawl read it or a web archive captured it: an athletics or
// alumni site links back to the institution it belongs to. The candidate's
// archived homepage is read while it is examined, so this needs no contact
// with the candidate. It only corroborates: anyone can link to the
// organization, so it never finds a candidate itself.
func linksBack(ctx context.Context, g graph.Graph, candidates, ownDomains []string,
	add func(string, string, string, ...graph.WitnessEdge)) {
	resolver, ok := g.(graph.AssetResolver)
	if !ok || len(ownDomains) == 0 {
		return
	}
	for _, cand := range candidates {
		if withinAny(cand, ownDomains) {
			continue
		}
		for _, home := range homepageURLs(cand) {
			res, err := resolver.ResolveAsset(ctx, graph.AssetSelector{Type: "URL", Field: "url", Value: home}, 2)
			if err != nil || len(res.Candidates) == 0 {
				continue
			}
			if linksTo(ctx, g, res.Candidates[0].Asset.ID, cand, ownDomains, add) {
				break
			}
		}
	}
}

// linksTo adds the first link of one homepage's files to an own domain, and
// reports whether it found one.
func linksTo(ctx context.Context, g graph.Graph, homeID, cand string, ownDomains []string,
	add func(string, string, string, ...graph.WitnessEdge)) bool {
	files, err := g.Edges(ctx, homeID, "out", "file", time.Time{})
	if err != nil {
		return false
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
			if host := strings.ToLower(graph.ContentString(target, "host")); host != "" && withinAny(host, ownDomains) {
				add(cand, SigLinksToOrganization, "its homepage links to the organization's site",
					witnessOf(fe, "URL", "File"), witnessOf(le, "File", "URL"))
				return true
			}
		}
	}
	return false
}

// homepageNameMin is the shortest organization name a candidate's homepage
// notice is matched against: a shorter one is part of too many names.
const homepageNameMin = 6

// homepageNotices adds, to each candidate already found, that its own
// homepage names the organization as its publisher: a copyright notice
// (©, (c) or Copyright, then the name) or schema.org Organization markup
// with the name, for any name the organization is known by (its name, legal
// name, or a name it claims, such as a former one). The notices are File
// properties the crawl or the web archive reader stored
// (fingerprint.PropCopyrightNotice, fingerprint.PropSchemaOrgName). It only
// corroborates: a news or partner page can name the organization too.
func homepageNotices(ctx context.Context, g graph.Graph, candidates, names, ownDomains []string,
	add func(string, string, string, ...graph.WitnessEdge)) {
	resolver, ok := g.(graph.AssetResolver)
	if !ok {
		return
	}
	var usable []string
	for _, n := range names {
		if utf8.RuneCountInString(strings.TrimSpace(n)) >= homepageNameMin &&
			!semantics.IsPlaceholderOrganization(n) {
			usable = append(usable, n)
		}
	}
	if len(usable) == 0 {
		return
	}

	for _, cand := range candidates {
		if withinAny(cand, ownDomains) {
			continue
		}
	pages:
		for _, home := range homepageURLs(cand) {
			res, err := resolver.ResolveAsset(ctx, graph.AssetSelector{Type: "URL", Field: "url", Value: home}, 2)
			if err != nil || len(res.Candidates) == 0 {
				continue
			}
			files, err := g.Edges(ctx, res.Candidates[0].Asset.ID, "out", "file", time.Time{})
			if err != nil {
				continue
			}
			for _, fe := range files {
				ev, err := g.Evidence(ctx, fe.ToID, allEvidence)
				if err != nil {
					continue
				}
				if how := namesPublisher(propertyValues(ev, fingerprint.PropCopyrightNotice),
					propertyValues(ev, fingerprint.PropSchemaOrgName), usable); how != "" {
					add(cand, SigHomepageNamesOrg, "its homepage names the organization: "+how,
						witnessOf(fe, "URL", "File"))
					break pages
				}
			}
		}
	}
}

// namesPublisher returns the notice or schema.org name that names one of
// names as a page's publisher, or "".
func namesPublisher(notices, orgNames, names []string) string {
	for _, name := range names {
		for _, n := range notices {
			if how := pageNamesOrganization(n, name); how != "" {
				return how
			}
		}
		for _, n := range orgNames {
			if strings.EqualFold(strings.TrimSpace(n), name) {
				return "schema.org Organization " + n
			}
		}
	}
	return ""
}

// homepageLeadMax is the most domains the organization's homepages link to,
// not named after it, that are read for corroboration in one search, and
// the most of them handed to the caller to examine (RelatedDomainsReport.Leads).
const homepageLeadMax = 20

// unnamedHomepageLinks returns the other registered domains the homepages of
// the organization's own domains link to, crawled or archived, that are not
// named after the own domain (homepageLinkPivot counts those): a former or
// differently named site of the organization, such as an athletics site
// under the institution's old initials, among the sponsors, partners and
// vendors a homepage also links. Shared platforms, registries and hosting
// domains are left out. Each comes with the edges that witness the link.
func unnamedHomepageLinks(ctx context.Context, g graph.Graph, ownApexes, ownDomains []string) ([]string,
	map[string][]graph.WitnessEdge) {
	resolver, ok := g.(graph.AssetResolver)
	if !ok {
		return nil, nil
	}
	witness := map[string][]graph.WitnessEdge{}
	var order []string
	for _, apexID := range ownApexes {
		apex, err := g.GetAsset(ctx, apexID)
		if err != nil {
			continue
		}
		name := graph.FQDNName(apex)
		label := domainLabel(name)
		for _, home := range homepageURLs(name) {
			res, err := resolver.ResolveAsset(ctx, graph.AssetSelector{Type: "URL", Field: "url", Value: home}, 2)
			if err != nil || len(res.Candidates) == 0 {
				continue
			}
			files, err := g.Edges(ctx, res.Candidates[0].Asset.ID, "out", "file", time.Time{})
			if err != nil {
				continue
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
						(utf8.RuneCountInString(label) >= homepageLabelMin && strings.Contains(domainLabel(cand), label)) {
						continue
					}
					if _, ok := witness[cand]; !ok {
						order = append(order, cand)
						witness[cand] = []graph.WitnessEdge{witnessOf(fe, "URL", "File"), witnessOf(le, "File", "URL")}
					}
				}
			}
		}
	}
	return order, witness
}

// homepageLeads weighs the domains the organization's homepages link to that
// are not named after it. One the other signals found already gets the
// link as a signal of its own. Another becomes a candidate only when its own
// homepage answers the link, linking back to the organization's site
// (linksBack) or naming the organization as its publisher
// (homepageNotices): an unnamed link alone is any sponsor's or vendor's.
// The rest, up to homepageLeadMax, are returned as leads for the caller to
// examine, which reads their archived homepages for a later search.
func homepageLeads(ctx context.Context, g graph.Graph, found map[string]bool, ownApexes, ownDomains,
	names []string, add func(string, string, string, ...graph.WitnessEdge)) []string {
	linked, witness := unnamedHomepageLinks(ctx, g, ownApexes, ownDomains)
	const label = "linked from the organization's homepage"

	var leads []string
	weighed := 0
	for _, d := range linked {
		if found[d] {
			add(d, SigHomepageLink, label, witness[d]...)
			continue
		}
		if weighed >= 2*homepageLeadMax {
			continue
		}
		weighed++

		var answers []func()
		answer := func(apex, signalID, signal string, w ...graph.WitnessEdge) {
			answers = append(answers, func() { add(apex, signalID, signal, w...) })
		}
		linksBack(ctx, g, []string{d}, ownDomains, answer)
		homepageNotices(ctx, g, []string{d}, names, ownDomains, answer)
		if len(answers) == 0 {
			if len(leads) < homepageLeadMax {
				leads = append(leads, d)
			}
			continue
		}
		add(d, SigHomepageLink, label, witness[d]...)
		for _, a := range answers {
			a()
		}
	}
	return leads
}
