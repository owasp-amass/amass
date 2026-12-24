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

func TestEvaluateHeaders(t *testing.T) {
	// answer is an answer with the headers h and Set-Cookie values cookies
	answer := func(h map[string]string, cookies ...string) httpAnswer {
		raw := map[string][]string{"Set-Cookie": cookies}
		for k, v := range h {
			raw[k] = []string{v}
		}
		return newHTTPAnswer(0, raw)
	}
	kinds := func(gaps []headerGap) []string {
		var out []string
		for _, g := range gaps {
			out = append(out, g.kind)
		}
		slices.Sort(out)
		return out
	}

	// A bare HTTPS response is missing every hardening header.
	bare := kinds(evaluateHeaders(answer(map[string]string{"server": "nginx"}), true, false))
	for _, want := range []string{HeaderNoHSTS, HeaderNoCSP, HeaderNoFrameGuard, HeaderNoSniffGuard} {
		if !slices.Contains(bare, want) {
			t.Errorf("bare HTTPS gaps = %v, want %s", bare, want)
		}
	}

	// A fully hardened response has no gaps.
	hardened := map[string]string{
		"strict-transport-security": "max-age=63072000; includesubdomains; preload",
		"content-security-policy":   "default-src 'self'; frame-ancestors 'none'",
		"x-frame-options":           "deny",
		"x-content-type-options":    "nosniff",
	}
	if g := evaluateHeaders(answer(hardened, "id=x; Path=/; Secure; HttpOnly"), true, false); len(g) != 0 {
		t.Errorf("hardened gaps = %+v, want none", g)
	}

	// A CSP with frame-ancestors substitutes for X-Frame-Options.
	if g := kinds(evaluateHeaders(answer(hardened), true, false)); slices.Contains(g, HeaderNoFrameGuard) {
		t.Errorf("frame-ancestors should satisfy clickjacking protection: %v", g)
	}

	// HSTS is not expected on a plain-HTTP service.
	if g := kinds(evaluateHeaders(answer(map[string]string{"server": "nginx"}), false, false)); slices.Contains(g, HeaderNoHSTS) {
		t.Errorf("HSTS flagged on non-HTTPS service: %v", g)
	}

	// A cookie without Secure or HttpOnly is insecure.
	if g := kinds(evaluateHeaders(answer(hardened, "s=1; Path=/"), true, false)); !slices.Contains(g, HeaderInsecureCookie) {
		t.Errorf("insecure cookie not flagged: %v", g)
	}
}

func TestFindHeaders(t *testing.T) {
	g := graphtest.VendorFixture()
	add := func(id, typ string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: content}
	}
	link := func(from, label, to, rt string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: rt})
	}

	// A bare HTTPS web service with an insecure cookie.
	add("svc-weak", "Service", map[string]any{"service_type": "web-service",
		"attributes": map[string]any{"Server": []any{"nginx"}, "Set-Cookie": []any{"sid=abc; Path=/"}}})
	add("cert-weak", "TLSCertificate", map[string]any{"serial_number": "1"})
	link("owasp.org", "port", "svc-weak", "PortRelation")
	link("svc-weak", "certificate", "cert-weak", "SimpleRelation")
	// the host answers the same over HTTPS on another port
	add("svc-same", "Service", map[string]any{"service_type": "web-service",
		"attributes": map[string]any{"Server": []any{"nginx"}, "Set-Cookie": []any{"sid=abc; Path=/"}}})
	link("owasp.org", "port", "svc-same", "PortRelation")
	link("svc-same", "certificate", "cert-weak", "SimpleRelation")

	r, err := FindHeaders(context.Background(), g,
		graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}, g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}

	if len(r.Services) != 2 || r.Services[0].Host != "owasp.org" || !r.Services[0].HTTPS {
		t.Fatalf("services = %+v", r.Services)
	}
	// Missing lists missing hardening headers only; the insecure cookie is a
	// finding, not a nameless "missing header".
	if slices.Contains(r.Services[0].Missing, "") {
		t.Errorf("Missing has an empty header name: %+v", r.Services[0].Missing)
	}
	kinds := map[string]bool{}
	for _, f := range r.Findings {
		if kinds[f.Kind] {
			t.Errorf("%s is told twice of one host", f.Kind)
		}
		kinds[f.Kind] = true
	}
	for _, want := range []string{HeaderNoHSTS, HeaderNoCSP, HeaderInsecureCookie} {
		if !kinds[want] {
			t.Errorf("findings = %v, want %s", r.Findings, want)
		}
	}
}

// A plain-HTTP page that does not redirect to HTTPS is reported; a redirect
// answer is judged only by its HSTS and cookies, and one that leaves the
// organization's domains is reported.
func TestFindHeadersRedirects(t *testing.T) {
	g := graphtest.VendorFixture()
	add := func(id, typ string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: content}
	}
	link := func(from, label, to, rt string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: rt})
	}
	headers := map[string]any{"Server": []any{"nginx"}}

	// port 80 serves the page itself
	add("svc-plain", "Service", map[string]any{"service_type": "web-service", "attributes": headers})
	link("owasp.org", "port", "svc-plain", "PortRelation")
	// www's port 80 redirects to HTTPS on the organization's own site
	add("svc-up", "Service", map[string]any{"service_type": "web-service",
		"attributes": map[string]any{"Location": []any{"https://owasp.org/"}}})
	add("url-own", "URL", map[string]any{"url": "https://owasp.org/", "host": "owasp.org", "scheme": "https"})
	link("www.owasp.org", "port", "svc-up", "PortRelation")
	link("svc-up", "redirects_to", "url-own", "SimpleRelation")
	// an HTTPS service that redirects to another company's site
	add("svc-away", "Service", map[string]any{"service_type": "web-service",
		"attributes": map[string]any{"Location": []any{"https://www.example.net/"}}})
	add("cert-away", "TLSCertificate", map[string]any{"serial_number": "2"})
	add("url-away", "URL", map[string]any{"url": "https://www.example.net/", "host": "www.example.net",
		"scheme": "https"})
	link("www.owasp.org", "port", "svc-away", "PortRelation")
	link("svc-away", "certificate", "cert-away", "SimpleRelation")
	link("svc-away", "redirects_to", "url-away", "SimpleRelation")

	// two language names that are aliases of a translation platform
	add("tr.platform.example", "FQDN", map[string]any{"name": "tr.platform.example"})
	for _, lang := range []string{"es", "fr"} {
		name := lang + ".owasp.org"
		add(name, "FQDN", map[string]any{"name": name})
		link("owasp.org", "node", name, "SimpleRelation")
		g.Links = append(g.Links, graph.Relation{ID: name + "-cname", FromID: name, ToID: "tr.platform.example",
			Label: "dns_record", Type: "BasicDNSRelation", Content: map[string]any{"header": map[string]any{"rr_type": 5}}})
		add("svc-"+lang, "Service", map[string]any{"service_type": "web-service", "attributes": headers})
		link(name, "port", "svc-"+lang, "PortRelation")
	}

	r, err := FindHeaders(context.Background(), g,
		graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}, g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	// the platform's names are reported once, as the platform's
	if text := r.Text(); !strings.Contains(text, "2 name(s) served by tr.platform.example: missing") ||
		strings.Contains(text, "es.owasp.org") {
		t.Errorf("report:\n%s", text)
	}
	var onPlatform int
	for _, f := range r.Findings {
		if f.Platform == "tr.platform.example" {
			onPlatform++
		}
	}
	if onPlatform == 0 {
		t.Errorf("the platform's findings are not marked: %+v", r.Findings)
	}

	got := map[string][]string{}
	for _, f := range r.Findings {
		got[f.Kind] = append(got[f.Kind], f.Host)
	}
	slices.Sort(got[HeaderNoHTTPSRedirect])
	if !slices.Equal(got[HeaderNoHTTPSRedirect], []string{"es.owasp.org", "fr.owasp.org", "owasp.org"}) {
		t.Errorf("no_https_redirect = %v; findings %+v", got[HeaderNoHTTPSRedirect], r.Findings)
	}
	if !slices.Equal(got[HeaderOffSiteRedirect], []string{"www.owasp.org"}) {
		t.Errorf("redirects_off_site = %v", got[HeaderOffSiteRedirect])
	}
	// the redirect answers name no missing page headers; the HTTPS one lacks HSTS
	if len(got[HeaderNoCSP]) != 3 || !slices.Equal(got[HeaderNoHSTS], []string{"www.owasp.org"}) {
		t.Errorf("CSP %v, HSTS %v", got[HeaderNoCSP], got[HeaderNoHSTS])
	}
	if !strings.Contains(r.Text(), "redirects to https://owasp.org/") {
		t.Errorf("report:\n%s", r.Text())
	}
}

// A host with no web service headers is judged from the crawler's stored
// answer of its home page, and its crawled pages show cookies set without
// their flags, an unhardened sign-in page and the software they name.
func TestFindHeadersCrawled(t *testing.T) {
	g := graphtest.VendorFixture()
	if g.EvidenceByID == nil {
		g.EvidenceByID = map[string][]graph.Evidence{}
	}
	page := func(id, raw, path string, headers map[string]any, login bool) {
		g.Assets[id] = graph.Asset{ID: id, Type: "URL", Key: raw,
			Content: map[string]any{"url": raw, "host": "owasp.org", "path": path, "scheme": "https"}}
		g.Links = append(g.Links, graph.Relation{ID: id + "-domain", FromID: id, ToID: "owasp.org",
			Label: "domain", Type: "SimpleRelation"})
		ev := []graph.Evidence{{Kind: httpResponseKind, Property: map[string]any{"status": 200, "headers": headers}}}
		if login {
			ev = append(ev, graphtest.SimpleProp("login_form", raw))
		}
		g.EvidenceByID[id] = ev
	}
	page("url-home", "https://owasp.org/", "/", map[string]any{
		"Strict-Transport-Security": []any{"max-age=63072000"},
		"Content-Security-Policy":   []any{"default-src 'self'"},
		"X-Frame-Options":           []any{"DENY"},
		"X-Content-Type-Options":    []any{"nosniff"},
	}, false)
	page("url-login", "https://owasp.org/login", "/login", map[string]any{
		"Set-Cookie":   []any{"PHPSESSID; Path=/"},
		"X-Powered-By": []any{"PHP/7.4.3"},
	}, true)
	// the same sign-in page, crawled with a query string
	page("url-login-next", "https://owasp.org/login?next=/a", "/login", map[string]any{
		"Set-Cookie": []any{"PHPSESSID; Path=/"},
	}, true)

	r, err := FindHeaders(context.Background(), g,
		graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}, g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}

	var home *ServiceHeaders
	for i := range r.Services {
		if r.Services[i].Host == "owasp.org" {
			home = &r.Services[i]
		}
	}
	if home == nil || !home.FromCrawl || len(home.Missing) != 0 {
		t.Fatalf("services = %+v", r.Services)
	}
	if len(r.Sites) != 1 {
		t.Fatalf("sites = %+v", r.Sites)
	}
	site := r.Sites[0]
	if site.Answers != 3 || !slices.Equal(site.InsecureCookies, []string{"/login"}) ||
		len(site.LoginPages) != 1 || site.LoginPages[0].Path != "/login" ||
		!slices.Equal(site.LoginPages[0].Missing,
			[]string{"Content-Security-Policy", "Strict-Transport-Security", "X-Frame-Options"}) ||
		!slices.Contains(site.Products, "PHP 7.4.3") {
		t.Errorf("site = %+v", site)
	}
	kinds := map[string]int{}
	for _, f := range r.Findings {
		kinds[f.Kind]++
	}
	if kinds[HeaderInsecureCookie] != 1 || kinds[HeaderLoginUnhardened] != 1 {
		t.Errorf("findings = %+v", r.Findings)
	}
	if text := r.Text(); !strings.Contains(text, "owasp.org (home page, from the crawl)") ||
		!strings.Contains(text, "sign-in page /login lacks") {
		t.Errorf("report:\n%s", text)
	}
}

// A redirect's target is reported with the names of its query parameters
// and without their values, its fragment or a password.
func TestMaskQuery(t *testing.T) {
	for _, c := range [][2]string{
		{"https://owasp.org/", "https://owasp.org/"},
		{"https://owasp.org/donate?lang", "https://owasp.org/donate?lang"},
		{"https://owasp.org/a?empty=&lang=en", "https://owasp.org/a?empty=&lang=xxxxx"},
		{"https://login.example.com/saml2?SAMLRequest=fZJNb9swDIb%2FiqG7&RelayState=ss%3Amem%3A1f3",
			"https://login.example.com/saml2?SAMLRequest=xxxxx&RelayState=xxxxx"},
		{"https://sso.example.com/cb?c2Vzc2lvbi10b2tlbi13aXRob3V0LWEtbmFtZQ", "https://sso.example.com/cb?xxxxx"},
		{"https://app.example.com/#access_token=abc123", "https://app.example.com/#xxxxx"},
		{"https://user:secret@owasp.org/x?token=abc", "https://user:xxxxx@owasp.org/x?token=xxxxx"},
		{"https://owasp.org/%zz?token=abc", "https://owasp.org/%zz?xxxxx"},
	} {
		if got := maskQuery(c[0]); got != c[1] {
			t.Errorf("maskQuery(%q) = %q, want %q", c[0], got, c[1])
		}
	}
}
