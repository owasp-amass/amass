// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"strconv"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/lens"
)

// withDashboard gives the world two targets, none being enumerated, with
// what their reports say and what each enumeration found new.
func withDashboard(t *testing.T, w *world) {
	t.Helper()
	withReports(t, w)
	found := []any{}
	// a problem of several hosts is one of them
	for _, host := range []string{"api.acme.example", "www.acme.example"} {
		found = append(found, obj{"severity": "critical", "title": "Known exploited", "asset": host, "fix": "update it"})
	}
	for i := range 7 {
		found = append(found, obj{"severity": "low", "title": "Alias " + strconv.Itoa(i) + " anyone may claim", "asset_id": "d2",
			"asset": "old" + strconv.Itoa(i) + ".acme.example", "detail": "points to nothing", "fix": "remove it"})
	}
	now := time.Now()
	certs := lens.CertificatesReport{Expiries: []lens.CertificateExpiry{
		{Subject: "a.acme.example", ID: "d2", Issuer: "Example CA", NotAfter: now.AddDate(0, 0, 9)},
		{Subject: "b.acme.example", ID: "d1", Issuer: "Example CA", NotAfter: now.AddDate(0, 0, 90)}}}
	gaps := lens.CoverageReport{Gaps: []lens.CoverageGap{
		{Name: "names_without_records", Covers: "Names checked in DNS", Missing: 10, Of: 100, Examples: []string{"x.acme.example"}, Fill: "Resolve them."},
		{Name: "domains_not_enumerated", Covers: "Domains enumerated", Missing: 2, Of: 3, Examples: []string{"acme.net.example", "acme.org.example"}, Fill: "A new enumeration finds what is under them."},
		{Name: "addresses_without_netblock", Covers: "Addresses in a network", Of: 40, Fill: "Look them up."}}}
	hosted := lens.NetworkReport{Hosting: []lens.HostingShare{{Party: "Acme Corporation", Own: true, Names: 52}, {Party: "Example CDN", Names: 31}},
		Networks: []lens.OwnNetwork{{CIDR: "198.51.100.0/24", Names: 52}, {CIDR: "203.0.113.0/24", Names: 1}}}
	web := lens.WebReport{Sites: []lens.WebSite{{Host: "www.acme.example", ID: "d2", Pages: 180}, {Host: "shop.acme.example", Pages: 40}}}
	views := map[string]lens.ReportView{}
	for name, r := range map[string]any{"findings": obj{"findings": found}, lens.LensCertificates: certs, lens.LensCoverage: gaps, lens.LensNetwork: hosted, lens.LensWeb: web} {
		view, err := lens.ViewReport(name, r, 100)
		if err != nil {
			t.Fatal(err)
		}
		views[name] = view
	}
	w.answers["report"] = answerFunc(func(c *call, _ *world) any {
		v := views[c.Query.Get("name")]
		return obj{"subject": c.Query.Get("subject"), "id": "d1", "owners": []any{}, "numbers": []any{}, "charts": v.Charts, "tables": v.Tables}
	})
	before := w.answers["dashboard"].(answerFunc)
	w.answers["dashboard"] = answerFunc(func(c *call, w *world) any {
		now := before(c, w).(obj)
		now["running"] = []any{}
		for i, x := range now["targets"].([]any) {
			last := obj{"run_id": "run-" + strconv.Itoa(i), "state": "finished", "started_at": "2026-12-20T10:00:00Z", "ended_at": "2026-12-20T11:00:00Z"}
			x.(obj)["last"] = last
		}
		return now
	})
	day := func(n int) string { return now.AddDate(0, 0, -n).Format(time.RFC3339) }
	w.answers["names_by_run"] = answerFunc(func(c *call, _ *world) any {
		if c.Query.Get("target") != "acme.example" {
			return obj{"runs": []any{}}
		}
		return obj{"first": obj{"run_id": "r0", "started_at": day(20), "new": 412},
			"runs": []any{obj{"run_id": "r1", "started_at": day(9), "new": 38}, obj{"run_id": "r2", "started_at": day(0), "new": 0}}}
	})
}

// The Dashboard draws a target at a glance, each report read once, and
// lists what stands out at it.
func TestAppDashboardAtAGlance(t *testing.T) {
	w := newWorld()
	withDashboard(t, w)
	p := openApp(t, w, "dashboard")
	p.loc("#page h1").expectText("Dashboard")
	p.loc("#glance h2").expectText("acme.example at a glance")
	p.loc("#glance figcaption").expectTexts("What Amass has covered", "Where its names are hosted",
		"Largest websites, by pages found", "Problems, by severity", "New host names, by enumeration",
		"When certificates run out")
	p.loc(".c-share .ckey").expectTexts("Critical1", "Low7")
	p.loc(".c-share .ckey").nth(1).expectAttr("href", "#/reports/findings/acme.example//Low")
	p.loc(".c-side .ccol .cn").expectTexts("38", "0")
	p.loc(".c-side .ccol").nth(1).expectContains("Today")
	p.loc(".c-side .ccol").nth(0).expectAttr("href", "#/runs/r1")
	p.loc(".c-side").expectContains("stored 412.")
	p.loc(".c-dates .cdot").expectCount(2)
	p.loc(".c-dates .cdot.is-medium").expectAttr("href", "/viz/t#focus=d2")
	// the widest gap first, with the data sources beside the report's
	p.loc(".c-cover .cbar .cl").expectTexts("Domains enumerated", "Data sources with a key",
		"Names checked in DNS", "Addresses in a network")
	p.loc(".c-cover .cbar .cn").expectTexts("1 of 3", "1 of 2", "90 of 100", "40 of 40")
	p.loc(".c-cover .cbar").nth(1).expectAttr("href", "#/sources")
	p.loc(".c-cover .ct .cgap").expectCount(3)

	// where its names are, the organization by its name, and its websites
	p.loc(".c-bars .cbar").expectTexts("Acme Corporation52", "Example CDN31", "www.acme.example180", "shop.acme.example40")
	p.loc(".c-bars .cbar").nth(1).expectAttr("href", "#/reports/network/acme.example//Example%20CDN")

	p.loc("#standing h2").expectText("What stands out at acme.example")
	p.loc("#standing tbody tr").expectCount(5)
	p.loc("#standing thead th").expectTexts("Severity", "What it is", "Where")
	p.loc("#standing tbody tr").first().expectContains("www.acme.example")
	p.loc(".types a").first().expectAttr("href", "#/assets/acme.example/name")

	// coming back does not read them again, nor does the report itself
	p.eval(`location.hash = "#/watches"`, nil)
	p.loc("#watches").expectVisible()
	p.eval(`location.hash = "#/dashboard"`, nil)
	p.loc("#standing tbody tr").expectCount(5)
	p.loc(".c-share .ckey").nth(1).click()
	p.loc("#page h1").expectText("Reports")
	if n := len(w.called("report")); n != 5 {
		t.Errorf("%d reports were worked out", n)
	}
	// a slice opens the report at what it stands for
	p.loc(".chip").expectText("Only Low ×")
	p.loc("table.rows tbody tr").expectCount(7)
	p.noProblems()
}

// Another target's charts are a click away, and one enumerated once has
// none of its enumerations.
func TestAppDashboardOfAnotherTarget(t *testing.T) {
	w := newWorld()
	withDashboard(t, w)
	p := openApp(t, w, "dashboard")
	p.loc("#targets button").nth(0).expectAttr("aria-pressed", "true")
	p.loc("#targets button").nth(1).click()
	p.loc("#glance h2").expectText("example.org at a glance")
	p.loc("#glance figcaption").expectTexts("What Amass has covered", "Where its names are hosted", "Largest websites, by pages found",
		"Problems, by severity", "When certificates run out")
	p.loc("#targets button").nth(1).expectAttr("aria-pressed", "true")
	p.noProblems()
}

// A gap opens the report at what is missing, and domains nobody enumerated
// lead to a new enumeration that names them.
func TestAppDashboardGapLeadsToAnEnumeration(t *testing.T) {
	w := newWorld()
	withDashboard(t, w)
	p := openApp(t, w, "dashboard")
	p.loc(".c-cover .cbar").first().click()
	p.loc("#page h1").expectText("Reports")
	p.loc(".chip").first().expectText("Only Domains enumerated ×")
	row := p.loc("table.rows tbody tr").first()
	row.expectContains("acme.org.example")
	row.getText("Enumerate them").click()
	p.loc("#page h1").expectText("New enumeration")
	var named string
	if p.loc("#target").prop("value", &named); named != "acme.net.example acme.org.example" {
		t.Errorf("the new enumeration names %q", named)
	}
	p.noProblems()
}
