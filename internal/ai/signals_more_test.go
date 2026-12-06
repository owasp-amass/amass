// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ai

import (
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// moreSignalsFixture adds evidence for the supporting, tiebreaker and
// negative signals to signalsFixture:
//   - 203.0.113.5's reverse DNS is portal.owasp.org, and alumni-mail.net
//     resolves to it;
//   - redirect.example's web service redirects to www.owasp.org, and
//     elsewhere.example's redirects to notowasp.org; a crawled page of
//     page-redirect.example redirects to www.owasp.org;
//   - owaspfoundation.org (OWASP's) and team-site.org use the same two provider
//     name servers; solo-site.org uses only one of them;
//   - jarm-twin.example's service has the JARM of www.owasp.org's.
func moreSignalsFixture() valueGraph {
	g := signalsFixture()
	add := func(id, typ, key string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: key, Content: content}
	}
	named := func(id, typ, name string) { add(id, typ, name, map[string]any{"name": name}) }
	link := func(from, label, to, rt string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to, Label: label,
			Type: rt})
	}
	registered := func(domain string) {
		named(domain, "FQDN", domain)
		add("dr-"+domain, "DomainRecord", domain, map[string]any{"domain": domain})
		add("cr-"+domain, "ContactRecord", "https://rdap.example/"+domain, nil)
		link(domain, "registration", "dr-"+domain, "SimpleRelation")
		link("dr-"+domain, "registrant_contact", "cr-"+domain, "SimpleRelation")
	}
	service := func(id string, attrs map[string]any) {
		add(id, "Service", id, map[string]any{"unique_id": id, "service_type": "web-service", "attributes": attrs})
	}

	add("ip-ptr", "IPAddress", "198.51.100.5", map[string]any{"address": "198.51.100.5"})
	link("ip-ptr", "ptr_record", "portal.owasp.org", "SimpleRelation")
	registered("alumni-mail.net")
	link("alumni-mail.net", "dns_record", "ip-ptr", "BasicDNSRelation")

	registered("redirect.example")
	service("svc-redirect", map[string]any{"Location": []any{"https://www.owasp.org/welcome"}})
	link("redirect.example", "port", "svc-redirect", "PortRelation")
	registered("elsewhere.example")
	service("svc-elsewhere", map[string]any{"Location": []any{"https://notowasp.org/owasp.org"}})
	link("elsewhere.example", "port", "svc-elsewhere", "PortRelation")
	registered("page-redirect.example")
	add("url-page-redirect", "URL", "https://page-redirect.example/old",
		map[string]any{"url": "https://page-redirect.example/old", "host": "page-redirect.example"})
	link("url-page-redirect", "domain", "page-redirect.example", "SimpleRelation")
	add("url-owasp-new", "URL", "https://www.owasp.org/new",
		map[string]any{"url": "https://www.owasp.org/new", "host": "www.owasp.org"})
	link("url-page-redirect", "redirects_to", "url-owasp-new", "SimpleRelation")

	named("owaspfoundation.org", "FQDN", "owaspfoundation.org")
	add("dr-owaspfoundation.org", "DomainRecord", "owaspfoundation.org", map[string]any{"domain": "owaspfoundation.org"})
	link("owaspfoundation.org", "registration", "dr-owaspfoundation.org", "SimpleRelation")
	link("dr-owaspfoundation.org", "registrant_contact", "cr-owasp", "SimpleRelation")
	for _, ns := range []string{"ada.ns.dnshost.example", "bob.ns.dnshost.example"} {
		named(ns, "FQDN", ns)
		link("dr-owaspfoundation.org", "name_server", ns, "SimpleRelation")
	}
	registered("team-site.org")
	link("dr-team-site.org", "name_server", "ada.ns.dnshost.example", "SimpleRelation")
	link("dr-team-site.org", "name_server", "bob.ns.dnshost.example", "SimpleRelation")
	registered("solo-site.org")
	link("dr-solo-site.org", "name_server", "ada.ns.dnshost.example", "SimpleRelation")

	const jarmHash = "2ad2ad0002ad2ad0042d42d000000ad"
	jarmID := "JARM:" + jarmHash
	add(jarmID, "Identifier", jarmID, map[string]any{"id_type": "JARM", "id": jarmHash})
	service("svc-www", nil)
	link("www.owasp.org", "port", "svc-www", "PortRelation")
	link("svc-www", "fingerprint", jarmID, "SimpleRelation")
	registered("jarm-twin.example")
	service("svc-twin", nil)
	link("jarm-twin.example", "port", "svc-twin", "PortRelation")
	link("svc-twin", "fingerprint", jarmID, "SimpleRelation")
	return g
}

func TestReverseDNSInTheNamespace(t *testing.T) {
	r := signalsReport(t, moreSignalsFixture())
	for _, id := range []string{"ip-ptr", "alumni-mail.net"} {
		c := candidateByID(r, id)
		if c == nil || !slices.Equal(signalIDs(c), []string{"reverse-dns-in-namespace"}) || c.Decision != lens.GapWeak {
			t.Errorf("%s = %+v", id, c)
		}
	}
}

func TestRedirectIntoTheNamespace(t *testing.T) {
	r := signalsReport(t, moreSignalsFixture())
	c := candidateByID(r, "redirect.example")
	if c == nil || !slices.Equal(signalIDs(c), []string{"web-redirect-to-organization"}) {
		t.Fatalf("redirect.example = %+v", c)
	}
	if c.Signals[0].Via != "Service location FQDN" {
		t.Errorf("via = %q", c.Signals[0].Via)
	}
	if c := candidateByID(r, "elsewhere.example"); c != nil {
		t.Errorf("a redirect to a look-alike host counted: %+v", c)
	}
	c = candidateByID(r, "page-redirect.example")
	if c == nil || !slices.Equal(signalIDs(c), []string{"web-redirect-to-organization"}) ||
		c.Signals[0].Via != "URL redirects_to URL" {
		t.Errorf("page-redirect.example = %+v", c)
	}
}

func TestSameNameServerSet(t *testing.T) {
	r := signalsReport(t, moreSignalsFixture())
	c := candidateByID(r, "dr-team-site.org")
	if c == nil || !slices.Equal(signalIDs(c), []string{"shared-nameserver-set"}) {
		t.Fatalf("team-site.org registration = %+v", c)
	}
	if c := candidateByID(r, "dr-solo-site.org"); c != nil {
		t.Errorf("a registration sharing one of two name servers counted: %+v", c)
	}
}

func TestJARMIsATiebreaker(t *testing.T) {
	r := signalsReport(t, moreSignalsFixture())
	c := candidateByID(r, "jarm-twin.example")
	if c == nil || !slices.Equal(signalIDs(c), []string{"tls-fingerprint-match"}) || c.Decision != lens.GapWeak {
		t.Fatalf("jarm-twin.example = %+v", c)
	}

	// A tiebreaker beside one strong signal still only needs review.
	if _, d := lens.ScoreGap([]lens.GapSignal{{Signal: "certificate-key-reuse"}, {Signal: "tls-fingerprint-match"}},
		true); d != lens.GapReview {
		t.Errorf("strong + tiebreaker = %s", d)
	}
	if _, d := lens.ScoreGap([]lens.GapSignal{{Signal: "certificate-key-reuse"}, {Signal: "hosting-in-footprint"}},
		true); d != lens.GapPropose {
		t.Errorf("strong + supporting = %s", d)
	}
}

func TestParkedPagesBlockProposals(t *testing.T) {
	g := moreSignalsFixture()
	g.Assets["svc-park"] = graph.Asset{ID: "svc-park", Type: "Service", Key: "svc-park", Content: map[string]any{
		"unique_id": "svc-park", "output": "<html><h1>This domain may be for sale!</h1></html>"}}
	g.Links = append(g.Links, graph.Relation{ID: "arts-port", FromID: "owasp-arts.org", ToID: "svc-park", Label: "port",
		Type: "PortRelation"})

	c := candidateByID(signalsReport(t, g), "owasp-arts.org")
	if c == nil || !slices.Contains(signalIDs(c), "parked-for-sale") || c.Decision != lens.GapReview {
		t.Errorf("a parked candidate = %+v", c)
	}
}
