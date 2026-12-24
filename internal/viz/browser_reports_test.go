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

// withReports gives the world the reports' menu, one report with rows
// enough to page through, and an inventory.
func withReports(t *testing.T, w *world) {
	t.Helper()
	withRuns(w)
	var menu []any
	for _, r := range lens.ReportRules() {
		menu = append(menu, obj{"name": r.Lens, "title": r.Title, "part": r.Part, "about": r.About,
			"needs_other": r.NeedsOther})
	}
	w.answers["reports"] = menu
	r := lens.CertificatesReport{Certificates: 31,
		Issuers: []lens.ChangeGroup{{Key: "Example CA", Count: 30, Examples: []string{"www.acme.example"}}}}
	r.Owners = []string{"Acme Corporation"}
	for i, kind := range []string{lens.CertWildcard, lens.CertExpired, lens.CertWeak} {
		r.Findings = append(r.Findings, lens.CertificateFinding{Kind: kind, Subject: string(rune('a'+i)) + ".acme.example",
			ID: "d2", Issuer: "Example CA", NotAfter: "2027-01-0" + string(rune('1'+i)), Names: 10 * (3 - i),
			Examples: []string{"one.acme.example", "two.acme.example", "three.acme.example", "four.acme.example"},
			Detail:   "=1+1 is not a formula"})
	}
	view, err := lens.ViewReport(lens.LensCertificates, r, 100)
	if err != nil {
		t.Fatal(err)
	}
	w.answers["report"] = answerFunc(func(c *call, _ *world) any {
		if c.Query.Get("subject") == "acme" {
			return obj{"candidates": []any{obj{"id": "d1", "type": "FQDN", "label": "acme.example"},
				obj{"id": "o1", "type": "Organization", "label": "Acme Example"}}}
		}
		if c.Query.Get("name") != lens.LensCertificates {
			return obj{"subject": "acme.example", "id": "d1", "owners": []any{}, "numbers": []any{}, "tables": []any{}}
		}
		return obj{"subject": "acme.example", "id": "d1", "owners": view.Owners, "numbers": view.Numbers,
			"tables": view.Tables}
	})
	now := time.Now().UTC()
	day := func(n int) string { return now.AddDate(0, 0, -n).Format(time.RFC3339) }
	assets := []any{obj{"kind": "address", "asset": "198.51.100.7", "id": "ip1", "first_stored": day(200), "last_seen": day(100)},
		obj{"kind": "certificate", "asset": "www.acme.example", "first_stored": day(3), "last_seen": day(3), "expires": day(-50)}}
	for i := range 230 {
		assets = append(assets, obj{"kind": "name", "asset": "host" + strconv.Itoa(i) + ".acme.example", "id": "d2",
			"addresses": []any{"198.51.100.7"}, "first_stored": day(i), "last_seen": day(0)})
	}
	w.answers["assets"] = obj{"subject": "acme.example", "id": "d1", "type": "FQDN", "owner": "Acme Corporation",
		"kinds": obj{"address": 1, "certificate": 1, "name": 230}, "assets": assets}
}

func TestAppReports(t *testing.T) {
	w := newWorld()
	withReports(t, w)
	p := openApp(t, w, "reports")
	// the last target enumerated is the one asked about
	p.loc(`.cfgnav a[aria-current="true"]`).expectText("Findings")
	p.loc("#nothing").expectText("Nothing stored has anything to say here.")
	if q := w.called("report")[0].Query; q.Get("subject") != "acme.example" || q.Get("name") != "findings" {
		t.Errorf("asked %v", q)
	}

	p.loc(`a[data-report="certificates"]`).click()
	p.loc("#page h2").expectText("Certificates")
	p.loc("#report .lead").expectContains("About acme.example and all that belongs to Acme Corporation.")
	p.loc("#report .figures dd").expectText("31")
	p.loc("#report .rtable").expectCount(2)
	found := p.loc("#report .rtable").first()
	rows := found.loc("tbody tr")
	rows.expectCount(3)
	rows.first().expectContains("Wildcard")

	// a column of numbers is sorted from the top, then from the bottom
	names := found.role("button", "Names covered")
	names.click()
	rows.first().expectContains("Wildcard")
	names.click()
	rows.first().expectContains("Weak signature")
	found.loc(`th[aria-sort="ascending"]`).expectText("Names covered")
	rows.first().role("button", "1 more").click()
	rows.first().expectContains("four.acme.example")

	// a report of two subjects asks for the second
	p.loc(`a[data-report="compare"]`).click()
	p.loc("#report").expectContains("Name what to compare acme.example with.")
	p.loc("#other").fill("example.org")
	p.loc(".subject").role("button", "Show").click()
	p.waitFor(func() (bool, string) {
		calls := w.called("report")
		return calls[len(calls)-1].Query.Get("other") == "example.org", "the second subject was not asked with"
	})

	// text that several assets hold is asked back
	p.loc("#subject").fill("acme")
	p.loc(".subject").role("button", "Show").click()
	p.loc("#choices li").expectCount(2)
	p.loc("#choices").role("button", "Acme Example").click()
	p.waitFor(func() (bool, string) {
		calls := w.called("report")
		return calls[len(calls)-1].Query.Get("subject") == "o1", "the asset chosen was not asked about"
	})
	p.noProblems()
}

func TestAppReportLeadsToTheGraph(t *testing.T) {
	w := newWorld()
	withReports(t, w)
	p := openApp(t, w, "reports/certificates/acme.example")
	p.loc("#report .rtable").nth(1).loc("tbody a").hasText("www.acme.example").click()
	p.ready()
	p.expectHash("focus", "d2")
	p.noProblems()
}

func TestAppAssets(t *testing.T) {
	w := newWorld()
	withReports(t, w)
	p := openApp(t, w, "assets/acme.example")
	p.loc("#assets .lead").expectContains("232 assets of acme.example, which belongs to Acme Corporation.")
	p.loc(".cfgnav a").expectTexts("Everything232", "Host names230", "IP addresses1", "Certificates1")
	p.loc("table.rows tbody tr").expectCount(100)
	p.loc("button.more").click()
	p.loc("table.rows tbody tr").expectCount(232)

	p.loc(`a[data-kind="name"]`).click()
	p.loc("#stored").selectOption("7")
	p.loc(`a[data-kind="name"]`).expectText("Host names7")
	p.loc("table.rows tbody tr").expectCount(7)
	p.loc("#stored").selectOption("")
	p.loc(".sec input").fill("host22")
	p.loc("table.rows tbody tr").expectCount(11)
	p.loc("#assets h2").expectContains("11 of 230")

	p.loc("#quiet").selectOption("90")
	p.loc("#assets").expectContains("Nothing fits what you chose.")
	p.loc(`a[data-kind=""]`).click()
	p.loc("table.rows tbody tr").expectCount(1)
	p.loc("table.rows tbody tr").expectContains("198.51.100.7")
	if n := len(w.called("assets")); n != 1 {
		t.Errorf("the assets were read %d times", n)
	}
	p.noProblems()
}

// With no enumeration running, Home shows what stands out at the target
// enumerated last, worked out once.
func TestAppHomeStandsOut(t *testing.T) {
	w := newWorld()
	withReports(t, w)
	var found []any
	for i := range 7 {
		found = append(found, obj{"severity": "high", "title": "Alias anyone may claim", "asset_id": "d2",
			"asset": "old" + strconv.Itoa(i) + ".example.org", "detail": "points to nothing", "fix": "remove it"})
	}
	view, err := lens.ViewReport("findings", obj{"findings": found}, 100)
	if err != nil {
		t.Fatal(err)
	}
	w.answers["report"] = obj{"subject": "example.org", "id": "d2", "owners": []any{}, "numbers": []any{},
		"tables": view.Tables}
	home := w.answers["home"].(answerFunc)
	w.answers["home"] = answerFunc(func(c *call, w *world) any {
		now := home(c, w).(obj)
		now["running"], now["targets"] = []any{}, now["targets"].([]any)[1:]
		return now
	})
	p := openApp(t, w, "home")
	p.loc("#standing h2").expectText("What stands out at example.org")
	p.loc("#standing tbody tr").expectCount(5)
	p.loc("#standing thead th").expectTexts("Severity", "What it is", "Where")
	p.loc("#standing tbody tr").first().expectContains("old0.example.org")
	p.eval(`location.hash = "#/watches"`, nil)
	p.loc("#watches").expectVisible()
	p.eval(`location.hash = "#/home"`, nil)
	p.loc("#standing tbody tr").expectCount(5)
	if n := len(w.called("report")); n != 1 {
		t.Errorf("the findings were worked out %d times", n)
	}
	p.loc("#standing").getText("All findings").click()
	p.loc("#page h1").expectText("Reports")
	p.noProblems()
}
