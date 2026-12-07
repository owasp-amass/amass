// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// addWebsite records org (added when missing, named name) as publishing
// https://<domain>/ as its official website, the URL on the domain's FQDN
// asset, whose ID is the domain.
func addWebsite(g *graphtest.FakeGraph, org, name, domain string) {
	if _, ok := g.Assets[org]; !ok {
		g.Assets[org] = graph.Asset{ID: org, Type: "Organization", Key: name + ":" + org,
			Content: map[string]any{"name": name}}
	}
	if _, ok := g.Assets[domain]; !ok {
		g.Assets[domain] = graph.Asset{ID: domain, Type: "FQDN", Key: domain, Content: map[string]any{"name": domain}}
	}
	u := "https://" + domain + "/"
	g.Assets[u] = graph.Asset{ID: u, Type: "URL", Key: u,
		Content: map[string]any{"url": u, "host": domain, "path": "/"}}
	g.Links = append(g.Links,
		graph.Relation{ID: "website-" + org + "-" + u, FromID: org, ToID: u, Label: "website", Type: "SimpleRelation"},
		graph.Relation{ID: "domain-" + u, FromID: u, ToID: domain, Label: "domain", Type: "SimpleRelation"})
}

// The organizations publishing a domain as their official website are
// found from the domain; a privacy proxy is not one.
func TestWebsiteOrganizations(t *testing.T) {
	g := graphtest.FakeGraph{Assets: map[string]graph.Asset{}}
	addWebsite(&g, "acme", "Acme Widgets Cooperative", "acme.example")
	g.Assets["proxy"] = graph.Asset{ID: "proxy", Type: "Organization", Key: "proxy",
		Content: map[string]any{"name": "Domains By Proxy, LLC"}}
	g.Links = append(g.Links, graph.Relation{ID: "website-proxy", FromID: "proxy", ToID: "https://acme.example/",
		Label: "website", Type: "SimpleRelation"})

	ties := WebsiteOrganizations(context.Background(), g, g.Assets["acme.example"])
	if len(ties) != 1 || ties[0].Org.ID != "acme" || ties[0].URL != "https://acme.example/" {
		t.Fatalf("ties = %+v", ties)
	}
}

// A domain whose registrant is redacted, served by a CDN, still has its
// family: the organization publishing it as its official website is the
// main organization, and the CDN stays out.
func TestFamilyOfficialWebsite(t *testing.T) {
	g := servedFamily("Cloudflare, Inc.")
	addWebsite(&g, "acme", "Acme Widgets Cooperative", "acme.example")

	r, err := FindOrganizationFamily(context.Background(), g, g.Assets["acme.example"])
	if err != nil {
		t.Fatal(err)
	}
	if r.Main == nil || r.Main.ID != "acme" {
		t.Fatalf("main = %+v, want acme; members %+v", r.Main, r.Members)
	}
	for _, m := range r.Members {
		if m.Organization.ID == "host" {
			t.Errorf("the CDN is a member: %+v", m)
		}
		if m.Organization.ID == "acme" && !slices.ContainsFunc(m.Evidence, func(e string) bool {
			return strings.Contains(e, "official website")
		}) {
			t.Errorf("acme's evidence = %v", m.Evidence)
		}
	}
	if out := FormatFamilyReport(r); strings.Contains(out, "No stored organization") {
		t.Errorf("report = %s", out)
	}
}

// With no registration naming the organization, the related-domains lens
// takes its official website's domain as its own; with one, the
// registration decides, as before.
func TestRelatedDomainsOwnFromWebsite(t *testing.T) {
	g := graphtest.FakeGraph{Assets: map[string]graph.Asset{}}
	addWebsite(&g, "acme", "Acme Widgets Cooperative", "acme.example")

	r, err := FindRelatedDomains(context.Background(), g, nil, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if !r.OwnFromWebsite || !slices.Equal(r.OwnDomains, []string{"acme.example"}) {
		t.Fatalf("own = %v from website %v", r.OwnDomains, r.OwnFromWebsite)
	}
	if out := FormatRelatedDomainsReport(r); !strings.Contains(out, "official website") {
		t.Errorf("report = %s", out)
	}

	reg, err := FindRelatedDomains(context.Background(), relatedDomainsGraph(), nil, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if reg.OwnFromWebsite || slices.Contains(reg.OwnDomains, "acme.org") {
		t.Errorf("a registered organization's own = %v from website %v", reg.OwnDomains, reg.OwnFromWebsite)
	}
}
