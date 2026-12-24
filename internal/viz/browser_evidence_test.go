// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

// withFindings gives a report whose findings rest on assets of the world.
func withFindings(t *testing.T, w *world) {
	withReports(t, w)
	report(t, w, "findings", obj{"findings": []any{
		obj{"severity": "info", "title": "No HSTS", "asset": "www.acme.example", "asset_id": "d2", "detail": "first",
			"evidence": []any{[]any{"d2"}}},
		obj{"severity": "info", "title": "No HSTS", "asset": "198.51.100.7", "asset_id": "ip1", "detail": "second",
			"evidence": []any{[]any{"d2", "ip1"}}},
		obj{"severity": "info", "title": "People", "detail": "counted, never named"}}})
}

// A finding leads to the graph of what it rests on: lit, listed in the
// details, and drawn again when the page is; the details lead back.
func TestFindingLeadsToItsEvidence(t *testing.T) {
	w := newWorld()
	withFindings(t, w)
	p := openApp(t, w, "reports/findings/acme.example")
	rows := p.loc("table.rows tbody tr")
	rows.expectCount(2)
	rows.nth(1).loc("td.leads a").expectCount(0) // it names no asset
	rows.nth(0).role("button", "Open").first().click()
	p.loc("tr.under tbody tr").nth(1).loc("td.leads a").expectCount(1)
	rows.nth(0).loc("td.leads a").first().click()

	p.ready()
	p.details().loc("h2").expectText("No HSTS")
	p.details().expectContains("Found at acme.example. It rests on these 2 stored assets")
	p.details().loc("ul.evidence li").expectCount(2)
	p.expectHash("focus", "d1")
	p.expectHash("evidence", "d2,d2~ip1")
	lit := func() (bool, string) {
		var on, root []string
		p.call("nodeClasses", &on, "ip1")
		p.call("nodeClasses", &root, "d1")
		return slices.Contains(on, "spot") && slices.Contains(root, "spotdim"), "the evidence is not lit apart from the rest"
	}
	p.waitFor(lit)
	p.eval("location.reload()", nil)
	p.ready()
	p.details().loc("h2").expectText("No HSTS")
	p.waitFor(lit)

	p.details().getText("Back to the findings").click()
	p.loc("#page h1").expectText("Reports")
	p.noProblems()
}

// A name in a report leads to the asset of that name, and one that is not
// stored stays as text.
func TestReportNamesLeadToTheirAssets(t *testing.T) {
	w := newWorld()
	withReports(t, w)
	report(t, w, "dangling_dns", obj{"findings": []any{
		obj{"kind": "stale_address", "name": "gone.acme.example", "target": "www.acme.example"},
		obj{"kind": "stale_address", "name": "www.acme", "target": "198.51.100.7"}}})
	p := openApp(t, w, "reports/dangling_dns/acme.example")
	rows := p.loc("table.rows tbody tr")
	// what only resembles a stored name is no link to it
	rows.nth(1).getText("www.acme").click()
	rows.nth(1).loc("a").expectCount(1)
	rows.nth(0).getText("www.acme.example").click()
	p.ready()
	p.expectHash("focus", "d2")
}

// The graph looks a name up itself, for a link opened in a new tab.
func TestGraphOpensAtAName(t *testing.T) {
	p := open(t, newWorld(), "name="+url.QueryEscape("198.51.100.7"))
	p.expectHash("focus", "ip1")
	p.details().loc("h2").first().expectText("198.51.100.7")
	p.noProblems()
}

// The details of an asset list the problems found on it, looked for only
// when asked.
func TestDetailsListTheProblemsFound(t *testing.T) {
	w := newWorld()
	w.answers["asset_findings"] = answerFunc(func(c *call, _ *world) any {
		subject := obj{"id": "d1", "type": "FQDN", "label": "acme.example"}
		if c.Query.Get("read") != "true" {
			return obj{"read": false, "subject": subject, "findings": []any{}}
		}
		return obj{"read": true, "subject": subject, "findings": []any{
			obj{"severity": "medium", "title": "CVE", "detail": "nginx 1.20.1", "vulnerabilities": 4, "fix": "Update it"},
			obj{"severity": "info", "title": "No HSTS"}}}
	})
	p := open(t, w, "focus=d2")
	found := p.details().loc(".problems")
	found.role("button", "Look for problems here").first().click()
	found.loc(".problem").expectCount(2)
	found.loc(".problem").first().expectContains("Medium CVE 4 vulnerabilities")
	found.loc(".problem").first().expectContains("What fixes it: Update it")
	found.getText("All findings of acme.example").expectAttr("href", "/viz/t/app#/reports/findings/acme.example")
	for _, c := range w.called("asset_findings")[:1] {
		if strings.Contains(c.Query.Encode(), "read=true") {
			t.Error("the problems were looked for before being asked")
		}
	}
	p.noProblems()
}
