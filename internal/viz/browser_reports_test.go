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
			"charts": view.Charts, "tables": view.Tables}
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
	// a problem of several hosts is one of them
	for _, host := range []string{"www.example.org", "api.example.org"} {
		found = append([]any{obj{"severity": "critical", "title": "Known exploited", "asset": host, "fix": "update it"}}, found...)
	}
	for i := range found[2:] {
		found[2+i].(obj)["title"] = "Alias " + strconv.Itoa(i) + " anyone may claim"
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
	p.loc("#standing tbody tr").first().expectContains("api.example.org")
	p.loc("#standing tbody tr").first().expectContains("www.example.org")
	p.loc("#standing tbody tr").nth(1).expectContains("old0.example.org")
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

// A program's vulnerabilities on one host are one row of the findings: a few
// of them, and the rest when asked for.
func TestReportsGatherVulnerabilities(t *testing.T) {
	w := newWorld()
	withReports(t, w)
	var found []any
	for i := range 6 {
		found = append(found, obj{"severity": "medium", "title": "CVE", "asset": "nginx 1.2", "via": "www.acme.example:443",
			"vulnerability": "CVE-2020-000" + strconv.Itoa(i), "cvss": 5 + float64(i)/2})
	}
	view, err := lens.ViewReport("findings", obj{"findings": found}, 100)
	if err != nil {
		t.Fatal(err)
	}
	w.answers["report"] = obj{"subject": "acme.example", "id": "d1", "owners": []any{}, "numbers": []any{}, "tables": view.Tables}
	p := openApp(t, w, "reports/findings/acme.example")
	row := p.loc("table.rows tbody tr")
	row.expectCount(1)
	row.roleExact("button", "Open").first().click()
	row = p.loc("tr.under tbody tr")
	row.expectCount(1)
	row.expectContains("CVE-2020-0002")
	row.expectContains("7.5")
	row.getText("3 more").click()
	row.expectContains("CVE-2020-0005")
	p.noProblems()
}

// The findings are one row a problem, with where it is; a row opens to every
// host with what is said of it, a search looks in them, and a download holds
// them all.
func TestReportsFindingsAreOneRowAProblem(t *testing.T) {
	w := newWorld()
	withReports(t, w)
	var found []any
	for i := range 5 {
		found = append(found, obj{"severity": "medium", "title": "Redirects off site", "asset": "host" + strconv.Itoa(i) + ".acme.example",
			"asset_id": "d2", "detail": "goes to place" + strconv.Itoa(i), "fix": "check it"})
	}
	for i := range 2 {
		found = append(found, obj{"severity": "info", "title": "No HSTS", "asset": "www" + strconv.Itoa(i) + ".acme.example",
			"detail": "no Strict-Transport-Security", "fix": "send it"})
	}
	view, err := lens.ViewReport("findings", obj{"findings": found}, 100)
	if err != nil {
		t.Fatal(err)
	}
	w.answers["report"] = obj{"subject": "acme.example", "id": "d1", "owners": []any{}, "numbers": []any{}, "tables": view.Tables}
	p := openApp(t, w, "reports/findings/acme.example")
	rows := p.loc("table.rows tbody tr")
	rows.expectCount(2)
	p.loc("table.rows thead th button").expectTexts("Severity", "What it is", "Where", "Places", "Details", "What fixes it")
	first := rows.nth(0)
	first.expectContains("host2.acme.example")
	first.expectContains("2 more")
	first.loc("td.fig").expectText("5")
	// what is the same of all is said in the row
	rows.nth(1).expectContains("no Strict-Transport-Security")

	first.roleExact("button", "Open").first().click()
	under := p.loc("tr.under table.rows tbody tr")
	under.expectCount(5)
	under.nth(4).expectContains("goes to place4")
	under.nth(4).loc("a").expectAttr("href", "/viz/t#focus=d2")
	first.getText("Close").click()
	p.loc("tr.under").expectCount(0)

	// the search looks in what the rows open to
	p.loc(".sec input").expectCount(0) // too few rows to need one
	p.eval(`URL.createObjectURL = (b) => { b.text().then((t) => { window.saved = t; }); return "blob:x"; };
		HTMLAnchorElement.prototype.click = function () {}`, nil)
	p.loc(".csv").click()
	p.waitFor(func() (bool, string) {
		var lines, last int
		p.eval(`(window.saved || "").trim().split("\r\n").length`, &lines)
		p.eval(`(window.saved || "").indexOf("goes to place3")`, &last)
		return lines == 8 && last > 0, "the file does not hold every host"
	})
	p.noProblems()
}

// report answers one report as the server gives it.
func report(t *testing.T, w *world, name string, r any) {
	t.Helper()
	view, err := lens.ViewReport(name, r, 1000)
	if err != nil {
		t.Fatal(err)
	}
	w.answers["report"] = obj{"subject": "acme.example", "id": "d1", "owners": []any{}, "numbers": view.Numbers,
		"charts": view.Charts, "tables": view.Tables}
}

// The charts above a report's tables are drawn from their rows, and a click
// on a mark shows the rows it stands for alone, until it is taken back.
func TestReportsChartsNarrowTheTable(t *testing.T) {
	w := newWorld()
	withReports(t, w)
	var found []any
	add := func(severity, title string, n int) {
		for i := range n {
			found = append(found, obj{"severity": severity, "title": title, "asset": "host" + strconv.Itoa(i) + ".acme.example"})
		}
	}
	add("high", "No DMARC", 1)
	add("low", "Login pages", 6)
	add("info", "No HSTS", 11)
	add("info", "No content security policy", 4)
	report(t, w, "findings", obj{"findings": found})
	p := openApp(t, w, "reports/findings/acme.example")
	p.loc(".rcharts figure").expectCount(2)

	severity := p.loc(".c-share")
	severity.loc("figcaption").expectText("By severity")
	severity.loc(".ckey").expectCount(3)
	severity.loc(".cring text").expectText("4")
	severity.loc(".ckey").nth(2).expectText("Info2")
	widespread := p.loc(".c-bars")
	widespread.loc(".cbar").nth(0).expectText("No HSTS11")
	widespread.loc(".cbar").nth(3).expectText("No DMARC1")

	rows := p.loc("table.rows tbody tr")
	rows.expectCount(4)
	severity.loc(".ckey").nth(2).click()
	rows.expectCount(2)
	severity.loc(".ckey").nth(2).expectAttr("aria-pressed", "true")
	p.loc(".chip").expectText("Only Info ×")
	// one mark at a time
	widespread.loc(".cbar").nth(1).click()
	rows.expectCount(1)
	rows.first().expectContains("Login pages")
	severity.loc(".ckey").nth(2).expectAttr("aria-pressed", "false")
	p.loc(".chip").click()
	rows.expectCount(4)
	widespread.loc(".cbar").nth(1).expectAttr("aria-pressed", "false")
	p.noProblems()
}

// Dates are dots on a line for each authority, and a click on a bar of one
// table can narrow another.
func TestReportsChartsOfDates(t *testing.T) {
	w := newWorld()
	withReports(t, w)
	r := lens.CertificatesReport{Issuers: []lens.ChangeGroup{{Key: "Example CA", Count: 3}, {Key: "Sample Trust", Count: 1}}}
	now := time.Now()
	for i, days := range []int{-20, 10, 200} {
		r.Expiries = append(r.Expiries, lens.CertificateExpiry{Subject: string(rune('a'+i)) + ".acme.example", ID: "d2",
			Issuer: "Example CA", NotAfter: now.AddDate(0, 0, days)})
	}
	r.Expiries = append(r.Expiries, lens.CertificateExpiry{Subject: "z.acme.example", ID: "d2", Issuer: "Sample Trust",
		NotAfter: now.AddDate(0, 0, 90)})
	report(t, w, lens.LensCertificates, r)
	p := openApp(t, w, "reports/certificates/acme.example")
	line := p.loc(".c-dates")
	line.loc("figcaption").expectText("When they expire")
	line.loc(".cdot").expectCount(4)
	line.loc(".cdot.is-high").expectCount(1)
	line.loc(".cdot.is-medium").expectCount(1)

	expiries := p.loc(".rtable").nth(1).loc("tbody tr")
	expiries.expectCount(4)
	expiries.nth(0).expectContains("a.acme.example")
	p.loc(".c-bars .cbar").nth(1).click()
	expiries.expectCount(1)
	expiries.nth(0).expectContains("z.acme.example")
	p.loc(".rtable").nth(0).loc("tbody tr").expectCount(2)
	line.loc(".cdot.is-high").click()
	expiries.expectCount(1)
	expiries.nth(0).expectContains("a.acme.example")
	p.noProblems()
}

// A chart that would say nothing is left out: one bar alone, or sums of two
// currencies.
func TestReportsChartsLeftOut(t *testing.T) {
	w := newWorld()
	withReports(t, w)
	r := lens.FundingReport{}
	for i, c := range []string{"USD", "EUR"} {
		r.Rounds = append(r.Rounds, lens.FundingRound{Round: "Round " + c, Amount: 1000, Currency: c, Date: "202" + strconv.Itoa(i) + "-01-01",
			Investors: []string{"Example Fund"}})
	}
	report(t, w, lens.LensFunding, r)
	p := openApp(t, w, "reports/funding/acme.example")
	p.loc(".rtable").expectCount(1)
	p.loc(".rcharts").expectCount(0)

	r.Rounds[1].Currency = "USD"
	r.Rounds[1].Amount = 3000
	report(t, w, lens.LensFunding, r)
	p.loc(".read button").click()
	p.loc(".c-years .cbar").expectCount(2)
	p.loc(".c-years .cbar").nth(1).expectText("2021USD 3,000")
	p.loc(".c-years .cbar").nth(1).click()
	p.loc("table.rows tbody tr").expectCount(1)
	p.noProblems()
}
