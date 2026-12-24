// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/vuln"
)

// The report counts what a lens found, not the examples it names.
func TestReportCountsAllOfAClass(t *testing.T) {
	r := ExposureReport{Classes: []ExposureClass{{Name: exposureLoginPages, Title: "Login pages", Count: 24,
		Examples: []string{"a", "b"}}}}
	if n := r.FactCounts()[exposureLoginPages]; n != 24 || len(r.Facts()) != 2 {
		t.Errorf("counted %d login pages from %v", n, r.Facts())
	}
	if text := r.Text(); !strings.Contains(text, "Login pages (24)") || !strings.Contains(text, "and 22 more") {
		t.Errorf("text:\n%s", text)
	}

	g := postureFixture()
	report, err := FindReport(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	exposure, err := FindExposure(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range report.Findings {
		if f.Lens == "exposure" && f.Count != exposure.FactCounts()[f.Kind] {
			t.Errorf("%s: the report counts %d, the lens %d", f.Kind, f.Count, exposure.FactCounts()[f.Kind])
		}
	}
}

// A CVE two versions have is one CVE, and one an update fixes is not counted
// with those that still stand.
func TestVulnerableCountsDifferentCVEs(t *testing.T) {
	kev := vuln.Match{CVE: "CVE-2099-0001", KEV: true}
	plain := vuln.Match{CVE: "CVE-2099-0002"}
	r := VulnerableReport{Software: []VulnerableSoftware{
		{Product: "nginx", Version: "1.0", CVEs: []vuln.Match{kev, plain}, KEV: 1},
		{Product: "nginx", Version: "1.1", CVEs: []vuln.Match{kev}, KEV: 1,
			Update: []vuln.Match{plain, {CVE: "CVE-2099-0003", KEV: true}}, UpdateKEV: 1, Distribution: "Ubuntu"},
	}, UpdatedAt: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)}
	got := r.FactCounts()
	if got["kev"] != 1 || got["cve"] != 1 || got["update"] != 1 {
		t.Errorf("counts = %v", got)
	}
	for _, want := range []string{"2 identified version(s) with CVEs, 2 with known exploited ones",
		"however many versions have each: 2, 1 of them known exploited",
		"1 known exploited unless the update is installed"} {
		if !strings.Contains(r.Text(), want) {
			t.Errorf("text lacks %q:\n%s", want, r.Text())
		}
	}
}

// A site read by the crawler and by a probe of its service is one place.
func TestHostListed(t *testing.T) {
	places := []string{"www.owasp.org:443", "https://blog.owasp.org/", "[2001:db8::1]:443", "203.0.113.7"}
	for site, want := range map[string]bool{"https://www.owasp.org/": true, "https://WWW.owasp.org": true,
		"http://blog.owasp.org:8080": true, "https://[2001:db8::1]/": true, "https://203.0.113.7/": true,
		"https://owasp.org/": false} {
		if got := hostListed(places, site); got != want {
			t.Errorf("hostListed(%s) = %v, want %v", site, got, want)
		}
	}
}

// A lens that walks only some types says its number is not all the subject
// controls, and one that walks everything does not.
func TestFootprintTextSaysWhatItCounts(t *testing.T) {
	g := postureFixture()
	certs, err := FindCertificates(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(certs.Text(), "of the kinds this lens reads") {
		t.Errorf("certificates:\n%s", certs.Text())
	}
	for b, want := range map[*lensBase]string{
		{Footprint: 9}:                 "9 controlled asset(s)",
		{Footprint: 9, SkippedURLs: 3}: "9 controlled asset(s), the URLs on its hosts not counted",
	} {
		if got := b.footprintText(); got != want {
			t.Errorf("text = %q, want %q", got, want)
		}
	}
}

// Coverage counts the services listening on the subject's hosts as the
// services lens does.
func TestCoverageCountsListeningServices(t *testing.T) {
	g := graphtest.ServicesFixture()
	services, err := FindServices(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	r, err := FindCoverage(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{}, CoverageOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Listening == 0 || r.Listening != len(services.Services) {
		t.Errorf("coverage counts %d services, the services lens %d", r.Listening, len(services.Services))
	}
}

// A name whose alias leads to another name of the domain is served by the
// network that name is in; an alias to an outside name is not followed.
func TestFamilyFollowsItsOwnAliases(t *testing.T) {
	g := servedFamily("acme hosting cooperative")
	alias := func(name, target string) {
		for _, n := range []string{name, target} {
			if _, ok := g.Assets[n]; !ok {
				g.Assets[n] = graph.Asset{ID: n, Type: "FQDN", Key: n, Content: map[string]any{"name": n}}
			}
		}
		g.Links = append(g.Links,
			graph.Relation{ID: "node-" + name, FromID: "acme.example", ToID: name, Label: "node", Type: "SimpleRelation"},
			graph.Relation{ID: "cname-" + name, FromID: name, ToID: target, Label: "dns_record", Type: "BasicDNSRelation",
				Content: map[string]any{"header": map[string]any{"rr_type": 5}}})
	}
	alias("shop.acme.example", "www0.acme.example")
	alias("help.acme.example", "acme.desk.example.net")

	r, err := FindOrganizationFamily(context.Background(), g, g.Assets["acme.example"])
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(r.Networks, func(n FamilyNetwork) bool { return n.CIDR == "203.0.113.0/24" })
	if i < 0 || r.Networks[i].Names != 9 {
		t.Errorf("networks = %+v, want 9 names in 203.0.113.0/24", r.Networks)
	}
}
