// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// A domain whose service or crawled page redirects to one of the
// organization's hosts is related on the strong redirect-in signal, and one
// the organization's old site moved to, home page to home page, on the
// supporting redirect-out signal; a deep link and a vendor tenant host are
// not sites that moved. An identity provider's sign-in page and a host that
// redirects to more registered domains than the hub limit are never related
// this way.
func TestRelatedDomainsRedirects(t *testing.T) {
	g := relatedDomainsGraph()
	fqdn := func(id, name string) {
		g.Assets[id] = graph.Asset{ID: id, Type: "FQDN", Key: name, Content: map[string]any{"name": name}}
	}
	page := func(id, raw, hostID string) {
		host := graph.FQDNName(g.Assets[hostID])
		path := "/"
		if u, err := url.Parse(raw); err == nil {
			path = u.Path
		}
		g.Assets[id] = graph.Asset{ID: id, Type: "URL", Key: raw,
			Content: map[string]any{"url": raw, "host": host, "path": path}}
		g.Links = append(g.Links, graph.Relation{ID: "domain" + id, FromID: id, ToID: hostID, Label: "domain",
			Type: "SimpleRelation"})
	}
	link := func(from, to, label string) {
		g.Links = append(g.Links, graph.Relation{ID: label + from + to, FromID: from, ToID: to, Label: label,
			Type: "SimpleRelation"})
	}

	fqdn("fq_www_acme_net", "www.acme.net")
	link("fq_acme_net", "fq_www_acme_net", "node")
	page("url_home", "https://www.acme.net/", "fq_www_acme_net")
	g.Assets["svc_www"] = graph.Asset{ID: "svc_www", Type: "Service", Key: "svc_www", Content: map[string]any{}}
	link("fq_www_acme_net", "svc_www", "port")

	// a legacy domain's service forwards to the organization's home page
	fqdn("fq_old", "www.acme-old.com")
	g.Assets["svc_old"] = graph.Asset{ID: "svc_old", Type: "Service", Key: "svc_old", Content: map[string]any{}}
	link("fq_old", "svc_old", "port")
	link("svc_old", "url_home", "redirects_to")
	// a campaign domain's crawled page does too
	fqdn("fq_promo", "acme-promo.org")
	page("url_promo", "https://acme-promo.org/spring", "fq_promo")
	link("url_promo", "url_home", "redirects_to")
	// the organization's old site moved, home page to home page, to another
	// of its domains
	fqdn("fq_old_acme_net", "old.acme.net")
	link("fq_acme_net", "fq_old_acme_net", "node")
	page("url_old_home", "https://old.acme.net/", "fq_old_acme_net")
	fqdn("fq_new", "www.acme-new.com")
	page("url_new_home", "https://www.acme-new.com/", "fq_new")
	link("url_old_home", "url_new_home", "redirects_to")
	// a deep page sends visitors to a vendor's shop, and a vanity host to
	// the organization's tenant at a vendor: neither is a site that moved
	page("url_shop", "https://www.acme.net/shop", "fq_www_acme_net")
	fqdn("fq_store", "www.acme-shop.com")
	page("url_store", "https://www.acme-shop.com/", "fq_store")
	link("url_shop", "url_store", "redirects_to")
	fqdn("fq_meet", "meet.acme.net")
	link("fq_acme_net", "fq_meet", "node")
	g.Assets["svc_meet"] = graph.Asset{ID: "svc_meet", Type: "Service", Key: "svc_meet", Content: map[string]any{}}
	link("fq_meet", "svc_meet", "port")
	fqdn("fq_tenant", "acme.acme-meet.com")
	page("url_tenant", "https://acme.acme-meet.com/", "fq_tenant")
	link("svc_meet", "url_tenant", "redirects_to")
	// its sign-in goes to an identity provider
	fqdn("fq_idp", "login.microsoftonline.com")
	page("url_idp", "https://login.microsoftonline.com/common", "fq_idp")
	link("svc_www", "url_idp", "redirects_to")
	// a link host forwards to the organization and to eleven other domains
	fqdn("fq_links", "go.acme-links.com")
	page("url_links", "https://go.acme-links.com/a", "fq_links")
	link("url_links", "url_home", "redirects_to")
	for i := range 11 {
		id := fmt.Sprintf("dest%d", i)
		fqdn("fq_"+id, fmt.Sprintf("www.acme-dest%d.com", i))
		page("url_"+id, fmt.Sprintf("https://www.acme-dest%d.com/", i), "fq_"+id)
		page("url_links_"+id, fmt.Sprintf("https://go.acme-links.com/%d", i), "fq_links")
		link("url_links_"+id, "url_"+id, "redirects_to")
	}

	r, err := FindRelatedDomains(context.Background(), g, nil, "acme")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]HorizontalDomain{}
	for _, d := range r.Domains {
		got[d.Domain] = d
	}
	for domain, want := range map[string]string{"acme-old.com": SigRedirectsIn, "acme-promo.org": SigRedirectsIn,
		"acme-new.com": SigRedirectsOut} {
		if d := got[domain]; !slices.Equal(d.SignalIDs, []string{want}) {
			t.Errorf("%s %+v: want %s alone", domain, d, want)
		}
	}
	if _, strong := HorizontalScore([]string{SigRedirectsIn}, nil); !strong {
		t.Error("a redirect into the organization's site is not strong")
	}
	if _, strong := HorizontalScore([]string{SigRedirectsOut}, nil); strong {
		t.Error("a redirect from the organization's site would expand scope alone")
	}
	expand, _ := HorizontalExpansion(r)
	for _, e := range expand {
		if e.Domain == "acme-old.com" || e.Domain == "acme-promo.org" {
			t.Errorf("a redirect in is the candidate's word alone and expanded scope: %+v", e)
		}
	}
	for _, domain := range []string{"microsoftonline.com", "acme-links.com", "acme-shop.com", "acme-meet.com"} {
		if d, ok := got[domain]; ok && slices.ContainsFunc(d.SignalIDs, func(id string) bool {
			return id == SigRedirectsIn || id == SigRedirectsOut
		}) {
			t.Errorf("%s was related by a redirect: %+v", domain, d)
		}
	}
}
