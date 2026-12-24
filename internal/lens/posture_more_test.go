// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

func TestFindExposure(t *testing.T) {
	defer func(f func() time.Time) { serviceNow = f }(serviceNow)
	serviceNow = func() time.Time { return time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC) }

	g := graphtest.ServicesFixture()
	g.Assets["svc-rdp"] = graph.Asset{ID: "svc-rdp", Type: "Service", Key: "svc-rdp",
		Content: map[string]any{"unique_id": "svc-rdp", "service_type": "unknown"}}
	g.Links = append(g.Links, graph.Relation{ID: "portal-rdp", FromID: "portal.owasp.org", ToID: "svc-rdp",
		Label: "port", Type: "PortRelation", Content: map[string]any{"port_number": 3389, "protocol": "TCP"}})
	url := "https://portal.owasp.org/wp-admin/"
	g.Assets[url] = graph.Asset{ID: url, Type: "URL", Key: url, Content: map[string]any{"url": url}}
	g.Links = append(g.Links, graph.Relation{ID: "url-domain", FromID: url, ToID: "portal.owasp.org",
		Label: "domain", Type: "SimpleRelation"})

	// A web service whose stored page title is a sign-in page, and a URL
	// with a password in it.
	if g.EvidenceByID == nil {
		g.EvidenceByID = map[string][]graph.Evidence{}
	}

	svcWeb := g.Assets["svc-web"]
	content, _ := svcWeb.Content.(map[string]any)
	if content == nil {
		content = map[string]any{}
	}
	content["output"] = "<html><head><title>Sign in to your account</title></head><body>Please sign in.</body></html>"
	svcWeb.Content = content
	g.Assets["svc-web"] = svcWeb
	// A web service whose stored page is a monitoring console.
	g.Assets["svc-grafana"] = graph.Asset{ID: "svc-grafana", Type: "Service", Key: "svc-grafana",
		Content: map[string]any{"unique_id": "svc-grafana", "service_type": "web-service",
			"output": "<html><head><title>Grafana</title></head><body></body></html>"}}
	g.Links = append(g.Links, graph.Relation{ID: "portal-grafana", FromID: "portal.owasp.org", ToID: "svc-grafana",
		Label: "port", Type: "PortRelation", Content: map[string]any{"port_number": 443, "protocol": "TCP"}})
	g.EvidenceByID["portal.owasp.org"] = append(g.EvidenceByID["portal.owasp.org"],
		graphtest.TXTRecord("heritage=external-dns,external-dns/owner=prod,external-dns/resource=ingress/hr/portal"))
	secret := "https://ops:hunter2@files.owasp.org/share"
	g.Assets[secret] = graph.Asset{ID: secret, Type: "URL", Key: secret, Content: map[string]any{"url": secret,
		"username": "ops", "password": "hunter2"}}
	g.Links = append(g.Links, graph.Relation{ID: "secret-domain", FromID: secret, ToID: "portal.owasp.org",
		Label: "domain", Type: "SimpleRelation"})

	// A name aliased to a world-readable S3 bucket, stored by the probe as a
	// public CloudResource on the host's bucket relation.
	g.Assets["docs.owasp.org"] = graph.Asset{ID: "docs.owasp.org", Type: "FQDN", Key: "docs.owasp.org",
		Content: map[string]any{"name": "docs.owasp.org"}}
	g.Assets["owasp-public.s3.amazonaws.com"] = graph.Asset{ID: "owasp-public.s3.amazonaws.com", Type: "FQDN",
		Key: "owasp-public.s3.amazonaws.com", Content: map[string]any{"name": "owasp-public.s3.amazonaws.com"}}
	g.Links = append(g.Links,
		graph.Relation{ID: "owasp.org-node-docs", FromID: "owasp.org", ToID: "docs.owasp.org",
			Label: "node", Type: "SimpleRelation"},
		graph.Relation{ID: "docs-cname-bucket", FromID: "docs.owasp.org", ToID: "owasp-public.s3.amazonaws.com",
			Label: "dns_record", Type: "BasicDNSRelation", Content: map[string]any{"header": map[string]any{"rr_type": 5}}})
	g.Assets["sb-owasp-public"] = graph.Asset{ID: "sb-owasp-public", Type: "CloudResource", Key: "s3:owasp-public",
		Content: map[string]any{"unique_id": "s3:owasp-public", "name": "owasp-public", "provider": "Amazon Web Services",
			"service": "s3", "exists": true, "public": true}}
	g.Links = append(g.Links, graph.Relation{ID: "owasp-public-bucket", FromID: "owasp-public.s3.amazonaws.com",
		ToID: "sb-owasp-public", Label: "cloud_resource", Type: "SimpleRelation"})

	// A bucket host that is itself a footprint member (not reached via a CNAME),
	// also recorded world-readable; it must be flagged on its own, not only when
	// something aliases to it.
	g.Assets["owasp-direct.s3.amazonaws.com"] = graph.Asset{ID: "owasp-direct.s3.amazonaws.com", Type: "FQDN",
		Key: "owasp-direct.s3.amazonaws.com", Content: map[string]any{"name": "owasp-direct.s3.amazonaws.com"}}
	g.Links = append(g.Links, graph.Relation{ID: "owasp.org-node-directbucket", FromID: "owasp.org",
		ToID: "owasp-direct.s3.amazonaws.com", Label: "node", Type: "SimpleRelation"})
	g.Assets["sb-owasp-direct"] = graph.Asset{ID: "sb-owasp-direct", Type: "CloudResource", Key: "s3:owasp-direct",
		Content: map[string]any{"unique_id": "s3:owasp-direct", "name": "owasp-direct", "provider": "Amazon Web Services",
			"service": "s3", "exists": true, "public": true}}
	g.Links = append(g.Links, graph.Relation{ID: "owasp-direct-bucket", FromID: "owasp-direct.s3.amazonaws.com",
		ToID: "sb-owasp-direct", Label: "cloud_resource", Type: "SimpleRelation"})

	// A private bucket behind another name is not world-readable.
	g.Assets["private.owasp.org"] = graph.Asset{ID: "private.owasp.org", Type: "FQDN", Key: "private.owasp.org",
		Content: map[string]any{"name": "private.owasp.org"}}
	g.Assets["owasp-private.s3.amazonaws.com"] = graph.Asset{ID: "owasp-private.s3.amazonaws.com", Type: "FQDN",
		Key: "owasp-private.s3.amazonaws.com", Content: map[string]any{"name": "owasp-private.s3.amazonaws.com"}}
	g.Assets["sb-owasp-private"] = graph.Asset{ID: "sb-owasp-private", Type: "CloudResource", Key: "s3:owasp-private",
		Content: map[string]any{"unique_id": "s3:owasp-private", "name": "owasp-private", "provider": "Amazon Web Services",
			"service": "s3", "exists": true, "public": false}}
	g.Links = append(g.Links,
		graph.Relation{ID: "owasp.org-node-private", FromID: "owasp.org", ToID: "private.owasp.org",
			Label: "node", Type: "SimpleRelation"},
		graph.Relation{ID: "private-cname-bucket", FromID: "private.owasp.org", ToID: "owasp-private.s3.amazonaws.com",
			Label: "dns_record", Type: "BasicDNSRelation", Content: map[string]any{"header": map[string]any{"rr_type": 5}}},
		graph.Relation{ID: "owasp-private-bucket", FromID: "owasp-private.s3.amazonaws.com",
			ToID: "sb-owasp-private", Label: "cloud_resource", Type: "SimpleRelation"})

	r, err := FindExposure(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}

	classes := map[string]ExposureClass{}
	for _, c := range r.Classes {
		classes[c.Name] = c
	}
	if c := classes["remote_access"]; c.Count != 2 {
		t.Errorf("remote access = %+v (want the SSH and RDP services)", c)
	}
	// each service a class names is cited by the edge from its host
	ports := 0
	for _, w := range r.Witnesses() {
		if w.Label == "port" && w.FromID != "" && w.ToType == "Service" {
			ports++
		}
	}
	if ports < 2 {
		t.Errorf("the services classed are not cited: %+v", r.Witnesses())
	}
	// the URL a class names is cited by the walk to it
	if !slices.ContainsFunc(r.Witnesses(), func(w graph.WitnessEdge) bool { return w.EdgeID == "url-domain" }) {
		t.Errorf("the URL classed is not cited: %+v", r.Witnesses())
	}
	if c := classes["login_pages"]; c.Count != 2 || !slices.Contains(c.Examples, url) ||
		!slices.ContainsFunc(c.Examples, func(e string) bool {
			return strings.Contains(e,
				`"Sign in to your account"`)
		}) {
		t.Errorf("login pages = %+v (want the URL and the titled service)", c)
	}
	if c := classes["monitoring"]; c.Count != 1 || !strings.Contains(c.Examples[0], `Grafana: "Grafana"`) {
		t.Errorf("monitoring consoles = %+v", c)
	}
	if c := classes["url_credentials"]; c.Count != 1 || strings.Contains(r.Text(), "hunter2") ||
		!strings.Contains(c.Examples[0], "ops:xxxxx@files.owasp.org") {
		t.Errorf("URL credentials = %+v; the password must be masked", c)
	}
	if c := classes["internal_details_in_dns"]; c.Count != 1 || !strings.Contains(c.Examples[0], "ingress/hr/portal") {
		t.Errorf("internal details = %+v", c)
	}
	if classes[ExposureUnusualPort].Count != 1 || classes[ExposureBadCert].Count != 2 {
		t.Errorf("classes = %+v", r.Classes)
	}
	if c := classes[ExposurePublicBucket]; c.Count != 2 || !slices.Contains(c.Examples, "docs.owasp.org") ||
		!slices.Contains(c.Examples, "owasp-direct.s3.amazonaws.com") {
		t.Errorf("public bucket = %+v (want the aliased name and the direct bucket host)", c)
	}
	if !strings.Contains(r.Text(), "Remote access and shells (2)") {
		t.Errorf("report:\n%s", r.Text())
	}
}

func TestConcentrationLevels(t *testing.T) {
	cases := []struct {
		groups []ChangeGroup
		want   string
	}{
		{[]ChangeGroup{{Key: "Cloudflare", Count: 3}}, ConcentrationSingle},
		{[]ChangeGroup{{Key: "Cloudflare", Count: 4}, {Key: "NS1", Count: 1}}, ConcentrationDominant},
		{[]ChangeGroup{{Key: "Cloudflare", Count: 2}, {Key: "NS1", Count: 2}}, ConcentrationDiverse},
		{[]ChangeGroup{{Key: "Acme", Own: true, Count: 5}}, ConcentrationOwn},
		{[]ChangeGroup{{Key: "Acme", Own: true, Count: 5}, {Key: "NS1", Count: 1}}, ConcentrationFew},
		{[]ChangeGroup{{Key: "Acme", Own: true, Count: 1}, {Key: "NS1", Count: 4}}, ConcentrationSingle},
	}
	for _, c := range cases {
		got, ok := concentrationOf("DNS providers", "domain(s)", c.groups)
		if !ok || got.Level != c.want {
			t.Errorf("%+v: level %q, want %q", c.groups, got.Level, c.want)
		}
	}
	if _, ok := concentrationOf("DNS providers", "domain(s)", nil); ok {
		t.Error("an empty category was reported")
	}
}

func TestFindConcentration(t *testing.T) {
	g := postureFixture()
	r, err := FindConcentration(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}

	cats := map[string]Concentration{}
	for _, c := range r.Categories {
		cats[c.Category] = c
	}
	for _, name := range []string{
		"DNS providers",
		"registrars",
		"certificate authorities",
		"hosting",
		"mail providers",
	} {
		if _, ok := cats[name]; !ok {
			t.Errorf("missing %s in %+v", name, r.Categories)
		}
	}
	if c := cats["certificate authorities"]; c.Level != ConcentrationDiverse || c.Total != 3 {
		t.Errorf("certificate authorities = %+v", c)
	}
}

func TestFindCoverage(t *testing.T) {
	g := postureFixture()
	root := g.Assets["owasp.org"]
	root.LastSeen = time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)
	g.Assets["owasp.org"] = root
	ns := g.Assets["ns1.owasp.org"]
	ns.LastSeen = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	g.Assets["ns1.owasp.org"] = ns

	r, err := FindCoverage(context.Background(), g, postureCatalog(), root, LensLimits{}, CoverageOptions{})
	if err != nil {
		t.Fatal(err)
	}

	gaps := map[string]CoverageGap{}
	for _, gp := range r.Gaps {
		gaps[gp.Name] = gp
	}
	// owasp.org (MX + TXT) and _dmarc.owasp.org (TXT) have records though
	// no address, so the only gap is a name with no DNS record of any kind.
	if gp := gaps["names_without_records"]; gp.Missing != 0 || gp.Of != 4 {
		t.Errorf("names without records = %+v", gp)
	}
	if gp := gaps["domains_without_registration"]; gp.Missing != 0 || gp.Of != 1 {
		t.Errorf("domains without registration = %+v", gp)
	}
	if r.ByType["FQDN"] != 4 || !strings.Contains(r.Text(), "names without records: 0 of 4 (0%)") {
		t.Errorf("report:\n%s", r.Text())
	}
	if _, told := gaps[gapNotEnumerated]; told {
		t.Error("a caller that knows no enumeration was told of domains not enumerated")
	}

	// one that knows them is told which domains none was started for
	for enumerated, missing := range map[bool]int{true: 0, false: 1} {
		r, err := FindCoverage(context.Background(), g, postureCatalog(), root, LensLimits{},
			CoverageOptions{Examples: 100, Enumerated: func(string) bool { return enumerated }})
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(r.Gaps, func(gp CoverageGap) bool { return gp.Name == gapNotEnumerated })
		if i < 0 || r.Gaps[i].Of != 1 || r.Gaps[i].Missing != missing || r.Gaps[i].Covers == "" ||
			missing == 1 && r.Gaps[i].Examples[0] != "owasp.org" {
			t.Errorf("enumerated %v: %+v", enumerated, r.Gaps)
		}
	}
}

func TestFindGeography(t *testing.T) {
	g := postureFixture()
	g.Assets["loc"] = graph.Asset{ID: "loc", Type: "StreetAddress", Key: "100 Main St",
		Content: map[string]any{"address": "100 Main St", "city": "Utica", "country": "us"}}
	g.Links = append(g.Links, graph.Relation{ID: "owasp-loc", FromID: "owasp", ToID: "loc", Label: "street_address",
		Type: "SimpleRelation"})

	r, err := FindGeography(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Own) != 1 || r.Own[0].Key != "US" || !strings.Contains(r.Own[0].Examples[0], "Utica") {
		t.Errorf("own = %+v", r.Own)
	}

	hosted := map[string]int{}
	for _, h := range r.Hosting {
		hosted[h.Key] = h.Count
	}
	if hosted["US"] != 1 {
		t.Errorf("hosting = %+v", r.Hosting)
	}

	// A hosting party with no location of its own is placed by its
	// registration's registrant.
	g.Assets["cr-cdn"] = graph.Asset{ID: "cr-cdn", Type: "ContactRecord", Key: "cr-cdn"}
	g.Assets["loc-cdn"] = graph.Asset{ID: "loc-cdn", Type: "StreetAddress", Key: "1 Market St",
		Content: map[string]any{"address": "1 Market St", "city": "San Francisco", "country": "us"}}
	g.Links = append(g.Links,
		graph.Relation{
			ID:     "cdn-reg",
			FromID: "autnum-cdn",
			ToID:   "cr-cdn",
			Label:  "registrant_contact",
			Type:   "SimpleRelation",
		},
		graph.Relation{ID: "cdn-loc", FromID: "cr-cdn", ToID: "loc-cdn", Label: "street_address", Type: "SimpleRelation"})
	r, err = FindGeography(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}

	hosted = map[string]int{}
	for _, h := range r.Hosting {
		hosted[h.Key] = h.Count
	}
	if hosted["US"] != 2 || hosted["unknown"] != 0 {
		t.Errorf("hosting after registrant = %+v", r.Hosting)
	}
}

func TestFindGeographyPrimaryCountry(t *testing.T) {
	g := postureFixture()
	// An organization subject gets a single inferred country from its
	// jurisdiction, alongside the per-address counts.
	g.Assets["acme"] = graph.Asset{ID: "acme", Type: "Organization", Key: "Acme:acme",
		Content: map[string]any{"name": "Acme", "jurisdiction": "US-DE"}}

	r, err := FindGeography(context.Background(), g, postureCatalog(), g.Assets["acme"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Primary) != 1 || r.Primary[0].Country != "US" || r.Primary[0].Signal != "jurisdiction" {
		t.Fatalf("primary = %+v", r.Primary)
	}
	if !strings.Contains(r.Text(), "Inferred country: US") {
		t.Errorf("text:\n%s", r.Text())
	}
	facts := strings.Join(r.Facts(), "; ")
	if !strings.Contains(facts, "primarily in US") {
		t.Errorf("facts = %q", facts)
	}
}

func TestFindShared(t *testing.T) {
	g := postureFixture()
	// Utica's registration uses the same DNS provider.
	g.Links = append(g.Links, graph.Relation{ID: "drh-ns", FromID: "dr-utica", ToID: "pdns1.ultradns.net",
		Label: "name_server", Type: "SimpleRelation"})

	r, err := FindShared(context.Background(), g, postureCatalog(), g.Assets["owasp.org"],
		g.Assets["utica.edu"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}

	shared := false
	for _, v := range r.SharedVendors {
		shared = shared || strings.Contains(strings.ToLower(v.Key), "ultradns")
	}
	if !shared || r.OnlyA == 0 || r.OnlyB == 0 {
		t.Errorf("compare = %+v", r)
	}
	if !strings.Contains(r.Text(), "Outside parties both depend on") {
		t.Errorf("report:\n%s", r.Text())
	}

	if _, err := FindShared(context.Background(), g, postureCatalog(), g.Assets["owasp.org"],
		g.Assets["owasp.org"], LensLimits{}); err == nil {
		t.Error("a subject was compared with itself")
	}
}

// A lens reads the whole footprint: many subdomains do not crowd out the
// URLs and services. A run an optional asset limit stops says it is partial.
func TestFootprintHasEveryKind(t *testing.T) {
	g := graphtest.ServicesFixture()
	for i := 0; i < 300; i++ {
		name := fmt.Sprintf("host%d.owasp.org", i)
		g.Assets[name] = graph.Asset{ID: name, Type: "FQDN", Key: name, Content: map[string]any{"name": name}}
		g.Links = append(g.Links, graph.Relation{ID: "n" + name, FromID: "owasp.org", ToID: name, Label: "node",
			Type: "SimpleRelation"})
	}

	url := "https://portal.owasp.org/login"
	g.Assets[url] = graph.Asset{ID: url, Type: "URL", Key: url, Content: map[string]any{"url": url}}
	g.Links = append(g.Links, graph.Relation{ID: "u", FromID: url, ToID: "portal.owasp.org", Label: "domain",
		Type: "SimpleRelation"})

	r, err := SearchControlled(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], nil, 1000, LensLimits{})
	if err != nil {
		t.Fatal(err)
	}

	full := r.FootprintTypes

	whole, err := FindExposure(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if whole.Truncated || whole.URLs != 1 || whole.Services == 0 {
		t.Errorf("footprint (full %v): %d URLs, %d services, truncated %v (%s)", full, whole.URLs,
			whole.Services, whole.Truncated, whole.Reason)
	}

	limited, err := FindExposure(context.Background(), g, postureCatalog(), g.Assets["owasp.org"],
		LensLimits{MaxAssets: 60})
	if err != nil {
		t.Fatal(err)
	}
	if !limited.Truncated || limited.Reason != "controlled asset limit" {
		t.Errorf("a limited run is not partial: truncated %v (%s)", limited.Truncated, limited.Reason)
	}
}
