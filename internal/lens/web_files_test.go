// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// A domain declaring the same app as one of the organization's hosts is
// strong evidence, one declaring another app of the same developer team is
// supporting, a site the host's asset links file shares its saved sign-ins
// with is strong, and a domain the host's cross-domain policy names is an
// allowed origin.
func TestWebFilePivot(t *testing.T) {
	g := graphtest.PlannedGraph{FakeGraph: graphtest.FakeGraph{Assets: map[string]graph.Asset{},
		EvidenceByID: map[string][]graph.Evidence{}}}
	add := func(id, typ, key string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: key, Content: content}
	}
	link := func(from, label, to string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: "SimpleRelation"})
	}
	host := func(name string) {
		add(name, "FQDN", name, map[string]any{"name": name})
	}
	file := func(id, h, path string) {
		raw := "https://" + h + path
		add(id, "URL", raw, map[string]any{"url": raw, "host": h, "path": path})
		host(h)
		link(id, "domain", h)
	}
	ident := func(id, idType, value string) {
		add(id, "Identifier", idType+":"+value, map[string]any{"unique_id": idType + ":" + value, "id": value,
			"id_type": idType})
	}

	host("acme.com")
	link("acme.com", "node", "www.acme.com")
	file("own-aasa", "www.acme.com", "/.well-known/apple-app-site-association")
	file("sib-aasa", "acme-shop.net", "/apple-app-site-association")
	file("team-aasa", "acme-labs.io", "/.well-known/apple-app-site-association")
	ident("app", fingerprint.AppleApp, "ABCDE12345.com.acme.app")
	ident("other-app", fingerprint.AppleApp, "ABCDE12345.com.acme.labs")
	ident("team", fingerprint.AppleTeam, "ABCDE12345")
	link("own-aasa", "fingerprint", "app")
	link("own-aasa", "fingerprint", "team")
	link("sib-aasa", "fingerprint", "app")
	link("sib-aasa", "fingerprint", "team")
	link("team-aasa", "fingerprint", "other-app")
	link("team-aasa", "fingerprint", "team")

	// a vanity name of a SaaS platform serves the platform's app, shared by
	// every customer: not evidence
	link("acme.com", "node", "events.acme.com")
	file("vanity-aasa", "events.acme.com", "/.well-known/apple-app-site-association")
	host("vanity.platform.example")
	g.Links = append(g.Links, graph.Relation{ID: "events-cname", FromID: "events.acme.com",
		ToID: "vanity.platform.example", Label: "dns_record", Type: "BasicDNSRelation",
		Content: map[string]any{"header": map[string]any{"rr_type": 5}}})
	file("customer-aasa", "involved.customer.example", "/.well-known/apple-app-site-association")
	ident("platform-app", fingerprint.AppleApp, "PLATFORM01.com.platform.events")
	link("vanity-aasa", "fingerprint", "platform-app")
	link("customer-aasa", "fingerprint", "platform-app")

	// a vendor's app the organization's own host also declares
	file("school-aasa", "portal.school.example", "/.well-known/apple-app-site-association")
	ident("vendor-app", fingerprint.AppleApp, "VENDOR0001.com.vendor.portal")
	link("own-aasa", "fingerprint", "vendor-app")
	link("school-aasa", "fingerprint", "vendor-app")

	file("policy", "acme.com", "/crossdomain.xml")
	host("acme-media.org")
	link("policy", "allowed_origin", "acme-media.org")

	// sign-ins shared from the organization's host count; from the platform
	// host behind an alias they do not
	file("own-links", "www.acme.com", "/.well-known/assetlinks.json")
	host("login.acme-id.net")
	link("own-links", "shares_credentials", "login.acme-id.net")
	file("vanity-links", "events.acme.com", "/.well-known/assetlinks.json")
	host("www.platform-partner.example")
	link("vanity-links", "shares_credentials", "www.platform-partner.example")

	got := map[string]string{}
	webFilePivot(context.Background(), g, []string{"acme.com"}, []string{"acme.com"}, nil,
		func(apex, sig, _ string, _ ...graph.WitnessEdge) {
			if got[apex] == "" || sig == SigSharedApp {
				got[apex] = sig
			}
		})

	want := map[string]string{"acme-shop.net": SigSharedApp, "acme-labs.io": SigSharedAppPublisher,
		"acme-media.org": SigAllowedOrigin, "school.example": SigSharedVendorApp,
		"acme-id.net": SigSharedSignIn}
	if len(got) != len(want) {
		t.Fatalf("pivot = %v, want %v", got, want)
	}
	for apex, sig := range want {
		if got[apex] != sig {
			t.Errorf("%s: %q, want %q", apex, got[apex], sig)
		}
	}
	if _, strong := HorizontalScore([]string{SigSharedSignIn}, nil); !strong {
		t.Error("a shared sign-in should be strong")
	}
	if _, strong := HorizontalScore([]string{SigSharedAppPublisher}, nil); strong {
		t.Error("a shared developer account alone scored as strong")
	}
}

func TestAppNamespace(t *testing.T) {
	for _, tc := range []struct{ idType, value, want string }{
		{fingerprint.AndroidApp, "com.example.mobile", "example.com"},
		{fingerprint.AndroidApp, "edu.example.mobile", "example.edu"},
		{fingerprint.AndroidApp, "uk.co.acme.app", "acme.co.uk"},
		{fingerprint.AppleApp, "ABCDE12345.com.acme.app", "acme.com"},
		{fingerprint.AppleApp, "ABCDE12345.app", ""},
	} {
		if got := appNamespace(tc.idType, tc.value); got != tc.want {
			t.Errorf("appNamespace(%s) = %q, want %q", tc.value, got, tc.want)
		}
	}
}
