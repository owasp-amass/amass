// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// Only a site's front page is an organization's official website. A page it
// lists (a page deep in a site, or one a collector marks as an office's
// page) only corroborates a domain another signal found, and a host of a
// shared web service, listed or listed by many organizations, never counts.
func TestOfficialWebsiteGuards(t *testing.T) {
	g := relatedDomainsGraph()
	g.EvidenceByID = map[string][]graph.Evidence{}
	site := func(org, id, raw, host, path string) {
		g.Assets[id] = graph.Asset{ID: id, Type: "URL", Key: raw,
			Content: map[string]any{"url": raw, "host": host, "path": path}}
		g.Links = append(g.Links, graph.Relation{ID: "website" + org + id, FromID: org, ToID: id,
			Label: "website", Type: "SimpleRelation"})
		fq := "fq_" + host
		if _, ok := g.Assets[fq]; !ok {
			g.Assets[fq] = graph.Asset{ID: fq, Type: "FQDN", Key: host, Content: map[string]any{"name": host}}
		}
		g.Links = append(g.Links, graph.Relation{ID: "domain" + id + fq, FromID: id, ToID: fq, Label: "domain",
			Type: "SimpleRelation"})
	}
	mark := func(org, id, page string) {
		g.EvidenceByID["website"+org+id] = []graph.Evidence{{Kind: "SimpleProperty",
			Property: map[string]any{"property_name": "website_page", "property_value": page}}}
	}

	// a hosted net price calculator, on a listed shared service
	site("acme", "u_npc", "https://npc.collegeboard.org/app/acme", "npc.collegeboard.org", "/app/acme")
	mark("acme", "u_npc", "net price calculator")
	// a page deep in acme.io's site, which the certificate signal finds
	site("acme", "u_io_page", "https://www.acme.io/about/team", "www.acme.io", "/about/team")
	// an office's page on a domain no other signal finds
	site("acme", "u_athletics", "https://acme-athletics.org/", "acme-athletics.org", "/")
	mark("acme", "u_athletics", "athletics page")
	// a front page on a host six organizations list as their website
	site("acme", "u_portal", "https://portal-hosting.example/", "portal-hosting.example", "/")
	for i := 2; i <= 6; i++ {
		other := "org" + strconv.Itoa(i)
		g.Assets[other] = graph.Asset{ID: other, Type: "Organization", Key: other, Content: map[string]any{"name": other}}
		site(other, "u_portal_"+other, "https://portal-hosting.example/"+other, "portal-hosting.example", "/"+other)
	}
	// a language root is a front page
	site("acme", "u_acme_shop", "https://acme-shop.com/en/", "acme-shop.com", "/en/")

	r, err := FindRelatedDomains(context.Background(), g, nil, "acme")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]HorizontalDomain{}
	for _, d := range r.Domains {
		got[d.Domain] = d
	}
	for _, apex := range []string{"collegeboard.org", "acme-athletics.org", "portal-hosting.example"} {
		if d, ok := got[apex]; ok {
			t.Errorf("%s became a candidate: %+v", apex, d)
		}
	}
	if d := got["acme.io"]; !slices.Contains(d.SignalIDs, SigWebsitePage) ||
		slices.Contains(d.SignalIDs, SigOfficialWebsite) {
		t.Errorf("acme.io should be corroborated by the page it lists: %+v", d)
	}
	if d := got["acme-shop.com"]; !slices.Contains(d.SignalIDs, SigOfficialWebsite) {
		t.Errorf("a language root should be an official website: %+v", d)
	}
	if d := got["acme.org"]; !slices.Contains(d.SignalIDs, SigOfficialWebsite) {
		t.Errorf("acme.org's front page should still be its official website: %+v", d)
	}

	var listed, hub bool
	for _, s := range r.HubSkips {
		switch {
		case s.Value == "npc.collegeboard.org" && s.Listed != "":
			listed = strings.Contains(s.String(), "shared_web_services.json")
		case s.Value == "portal-hosting.example":
			hub = s.Holders > 5
		}
	}
	if !listed || !hub {
		t.Errorf("hub skips = %+v", r.HubSkips)
	}
}

// A website's anchors, for an organization with no domains of its own,
// leave out the pages it lists and the shared services.
func TestWebsiteDomainsAreFrontPages(t *testing.T) {
	g := relatedDomainsGraph()
	g.EvidenceByID = map[string][]graph.Evidence{}
	add := func(id, raw, host, path string) {
		g.Assets[id] = graph.Asset{ID: id, Type: "URL", Key: raw,
			Content: map[string]any{"url": raw, "host": host, "path": path}}
		g.Assets["fq_"+id] = graph.Asset{ID: "fq_" + id, Type: "FQDN", Key: host, Content: map[string]any{"name": host}}
		g.Links = append(g.Links,
			graph.Relation{ID: "w" + id, FromID: "acme", ToID: id, Label: "website", Type: "SimpleRelation"},
			graph.Relation{ID: "d" + id, FromID: id, ToID: "fq_" + id, Label: "domain", Type: "SimpleRelation"})
	}
	add("u1", "https://npc.collegeboard.org/app/acme", "npc.collegeboard.org", "/app/acme")
	add("u2", "https://acme-news.org/press/2026", "acme-news.org", "/press/2026")
	got := websiteDomains(context.Background(), g, "acme")
	if !slices.Equal(got, []string{"acme.org"}) {
		t.Errorf("website domains = %v", got)
	}
}
