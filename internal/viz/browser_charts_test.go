// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"slices"
	"strings"
	"sync"
	"testing"
)

var chartSubject = obj{"id": "d1", "type": "FQDN", "label": "acme.example"}

// portsChart is the chart the server gives for the lenses' numbers.
func portsChart() obj {
	return obj{"kind": "ports", "subject": chartSubject, "title": "Services by port — acme.example",
		"unit": "services", "labels": []any{"443", "80", "22"}, "series": []any{obj{"values": []any{12, 7, 2}}}}
}

// hostingFlow is where the names are hosted, as the infrastructure view
// gives it.
func hostingFlow() obj {
	return obj{
		"root": chartSubject,
		"nodes": []any{
			obj{"id": "ip1", "type": "IPAddress", "label": "198.51.100.7", "layer": "address", "stored": true},
			obj{"id": "ip2", "type": "IPAddress", "label": "198.51.100.8", "layer": "address", "stored": true},
			obj{"id": "nb1", "type": "Netblock", "label": "198.51.100.0/24", "layer": "network", "stored": true},
			obj{"id": "as1", "type": "AutonomousSystem", "label": "AS64500", "layer": "autonomous_system", "stored": true},
			obj{"id": "org2", "type": "Organization", "label": "Example Vendor", "layer": "provider", "stored": true},
		},
		"edges": []any{obj{"from": "nb1", "to": "ip1", "label": "contains"}, obj{"from": "nb1", "to": "ip2", "label": "contains"},
			obj{"from": "as1", "to": "nb1", "label": "announces"}, obj{"from": "as1", "to": "org2", "label": "provider"}},
		"layers":  []any{"domain", "name", "address", "network", "autonomous_system", "provider"},
		"parties": obj{},
	}
}

// simpleChart is a chart of one bar, titled by its kind.
func simpleChart(kind string) obj {
	return obj{"kind": kind, "subject": chartSubject, "title": "Chart " + kind, "unit": "things",
		"labels": []any{"a"}, "series": []any{obj{"values": []any{1}}}}
}

func chartPane(p *page) *locator { return p.loc("#chartPane") }

func drawChart(p *page, name string) {
	p.t.Helper()
	p.chartFromMenu(name)
	chartPane(p).expectVisible()
	p.loc("#chartBox canvas").first().expectVisible()
}

// chartTitle is the title of the chart drawn, or "" when none is.
func chartTitle(p *page) string {
	return p.callString("chartTitle")
}

func expectChartTitle(p *page, want string) {
	p.t.Helper()
	p.waitFor(func() (bool, string) {
		got := chartTitle(p)
		return got == want, "the chart drawn is " + got + ", want " + want
	})
}

func expectHashWithout(p *page, part string) {
	p.t.Helper()
	p.waitFor(func() (bool, string) {
		h := p.callString("hash")
		return !strings.Contains(h, part), "the address " + h + " still holds " + part
	})
}

func TestChartOfTheFocus(t *testing.T) {
	w := newWorld()
	w.answers["chart"] = portsChart()
	p := open(t, w, "focus=d1")

	drawChart(p, "Services by port")
	p.loc("#chartNote").expectText("of acme.example")
	asked := w.called("chart")
	if len(asked) != 1 || asked[0].Query.Get("id") != "d1" || asked[0].Query.Get("kind") != "ports" {
		t.Fatalf("the chart was asked %d times, %v", len(asked), asked)
	}
	p.expectHash("chart", "ports")

	// another colour scheme draws it again, without asking again
	p.menu("View")
	p.loc("#theme").selectOption("Studio light")
	p.loc("#chartBox canvas").first().expectVisible()
	if n := len(w.called("chart")); n != 1 {
		t.Errorf("the chart was asked %d times", n)
	}

	// Esc closes the menu first, then the chart
	p.press("Escape")
	p.loc("#menubar .mdrop:not([hidden])").expectCount(0)
	chartPane(p).expectVisible()
	p.press("Escape")
	chartPane(p).expectHidden()
	expectHashWithout(p, "chart=")
	p.noProblems()
}

func TestChartHostingFlowAndTimeline(t *testing.T) {
	w := newWorld()
	w.answers["infrastructure"] = hostingFlow()
	p := open(t, w, "focus=d1")

	drawChart(p, "Where its names are hosted")
	if n := len(w.called("infrastructure")); n != 1 {
		t.Errorf("the hosting was asked %d times", n)
	}

	p.loc("#chartKind").selectOption("When the drawn assets were first stored")
	p.loc("#chartNote").expectText("of what is drawn")
	if n := len(w.called("chart")); n != 0 {
		t.Errorf("the timeline asked the server %d times", n)
	}
	p.loc("#chartClose").click()
	chartPane(p).expectHidden()
	p.noProblems()
}

func TestChartThatCannotBeDrawnSaysWhy(t *testing.T) {
	w := newWorld()
	w.answers["chart"] = reply{400, obj{"error": "ports has nothing to chart for acme.example"}}
	p := open(t, w, "focus=d1")
	p.chartFromMenu("Services by port")
	p.loc("#chartNote").expectText("ports has nothing to chart for acme.example")
}

func TestChartOwnersAndReviewBacklog(t *testing.T) {
	w := newWorld()
	w.answers["proposals"] = obj{"proposals": []any{}, "kinds": obj{"ownership": 3, "merge": 1}, "total": 4}
	p := open(t, w, "focus=d1")

	drawChart(p, "Who owns what is drawn")
	p.loc("#chartNote").expectText("of what is drawn")
	p.loc("#chartKind").selectOption("Proposals awaiting review")
	p.loc("#chartNote").expectText("of the whole database")
	if len(w.called("proposals")) == 0 {
		t.Error("the proposals were not asked for")
	}
	p.noProblems()
}

func TestChartFixesFromTheAttackPlan(t *testing.T) {
	w := newWorld()
	w.answers["attack_paths"] = obj{"subject": chartSubject, "paths": []any{}, "steps": []any{},
		"findings": []any{}, "lenses": []any{}, "states": obj{}, "fixes": []any{
			obj{"step": 1, "rule": "r1", "title": "Remove the dangling alias", "fix": "Delete the CNAME", "paths": 4,
				"likelihood": "high"},
			obj{"step": 2, "rule": "r2", "title": "Turn on DMARC enforcement", "fix": "p=reject", "paths": 2,
				"likelihood": "medium"}}}
	p := open(t, w, "focus=d1")
	drawChart(p, "Fixes that break the most attack paths")
	p.loc("#chartNote").expectText("of acme.example")
	asked := w.called("attack_paths")
	if len(asked) != 1 || asked[0].Query.Get("id") != "d1" {
		t.Errorf("the plan was asked %d times", len(asked))
	}
	p.noProblems()
}

func TestChartHostsGridAndExpiry(t *testing.T) {
	w := newWorld()
	w.answers["chart"] = answerFunc(func(c *call, _ *world) any {
		if c.Query.Get("kind") == "hosts" {
			return obj{"kind": "hosts", "subject": chartSubject, "title": "Ports by host — acme.example",
				"unit": "ports", "labels": []any{}, "series": []any{},
				"matrix": obj{"rows": []any{"www.acme.example", "api.acme.example"}, "columns": []any{"22", "443", "8443"},
					"cells":  []any{[]any{1, 0, 1}, []any{2, 0, 2}, []any{1, 1, 1}, []any{0, 1, 1}},
					"legend": obj{"1": "a port the service is expected on", "2": "a port unusual for the service"}}}
		}
		return obj{"kind": "expiry", "subject": chartSubject, "title": "When its certificates expire — acme.example",
			"unit": "certificates", "labels": []any{}, "series": []any{}, "warn_days": 30, "dates": []any{
				obj{"label": "old.acme.example", "group": "Example CA", "date": "2020-01-01", "id": "c1"},
				obj{"label": "<b>www.acme.example</b>", "group": "Example CA", "date": "2099-01-01", "id": "c2"}}}
	})
	p := open(t, w, "focus=d1")

	drawChart(p, "Ports by host")
	// with the pane open, choosing another chart draws it
	p.loc("#chartKind").selectOption("When its certificates expire")
	p.waitFor(func() (bool, string) {
		var kinds []string
		for _, c := range w.called("chart") {
			kinds = append(kinds, c.Query.Get("kind"))
		}
		return slices.Equal(kinds, []string{"hosts", "expiry"}), "the charts asked are " + strings.Join(kinds, ", ")
	})
	p.loc("#chartBox canvas").first().expectVisible()
	p.noProblems()
}

// A chart is of the focus: selecting an asset, which picking from a chart
// does, leaves another chart of the focus still.
func TestChartStaysOfTheFocusWhenSelecting(t *testing.T) {
	w := newWorld()
	w.answers["chart"] = answerFunc(func(c *call, _ *world) any { return simpleChart(c.Query.Get("kind")) })
	p := open(t, w, "focus=d1")
	drawChart(p, "Services by port")
	expectChartTitle(p, "Chart ports")

	// an address is selected, picked from the chart
	p.call("chartClick", nil, obj{"componentType": "series", "data": obj{"ids": []any{"ip1"}}, "name": "198.51.100.7"})
	p.loc("#details h2").expectText("198.51.100.7")
	p.chartFromMenu("Software its services run")
	expectChartTitle(p, "Chart products")
	p.loc("#chartNote").expectText("of acme.example")
	// the details stay as they were
	p.loc("#details h2").expectText("198.51.100.7")
	if ids := askedIDs(w, "chart"); !slices.Equal(ids, []string{"d1", "d1"}) {
		t.Errorf("the charts were asked of %v", ids)
	}
	p.noProblems()
}

// A chart that cannot be drawn of the focus says why, and offers the asset
// whose details are open.
func TestChartThatCannotBeDrawnOffersTheSelection(t *testing.T) {
	w := newWorld()
	w.answers["chart"] = answerFunc(func(c *call, _ *world) any {
		if c.Query.Get("id") == "d1" && c.Query.Get("kind") == "products" {
			return reply{400, obj{"error": "no services are stored for it"}}
		}
		return simpleChart(c.Query.Get("kind"))
	})
	p := open(t, w, "focus=d1")
	drawChart(p, "Services by port")
	expectChartTitle(p, "Chart ports")

	p.call("chartClick", nil, obj{"componentType": "series", "data": obj{"ids": []any{"d2"}}, "name": "www.acme.example"})
	p.loc("#details h2").expectText("www.acme.example")
	p.chartFromMenu("Software its services run")
	msg := p.loc("#chartMsg")
	msg.expectVisible()
	msg.expectContains("cannot be drawn of acme.example")
	msg.expectContains("no services are stored for it")
	if got := chartTitle(p); got != "" {
		t.Errorf("the chart before it is still shown: %s", got)
	}

	msg.role("button", "Draw it of www.acme.example, the selection").first().click()
	expectChartTitle(p, "Chart products")
	msg.expectHidden()
	p.loc("#chartNote").expectText("of www.acme.example")
	if ids := askedIDs(w, "chart"); !slices.Equal(ids, []string{"d1", "d1", "d2"}) {
		t.Errorf("the charts were asked of %v", ids)
	}
	p.noProblems()
}

// A chart that is open follows the focus.
func TestChartFollowsTheFocus(t *testing.T) {
	w := newWorld()
	w.answers["chart"] = answerFunc(func(c *call, _ *world) any { return simpleChart(c.Query.Get("kind")) })
	p := open(t, w, "focus=d1")
	drawChart(p, "Services by port")
	expectChartTitle(p, "Chart ports")

	p.details().loc(".drawnrels").role("button", "www.acme.example").first().click()
	p.details().loc("table").first().role("button", "www.acme.example").first().click()
	p.details().loc("h2").expectText("www.acme.example")
	p.details().role("button", "Make focus").first().click()
	p.loc("#chartNote").expectText("of www.acme.example")
	if ids := askedIDs(w, "chart"); !slices.Equal(ids, []string{"d1", "d2"}) {
		t.Errorf("the charts were asked of %v", ids)
	}
	p.noProblems()
}

func TestChartSlowShowsItIsBeingDrawn(t *testing.T) {
	w := newWorld()
	release := make(chan struct{})
	var once sync.Once
	let := func() { once.Do(func() { close(release) }) }
	w.answers["chart"] = answerFunc(func(c *call, _ *world) any {
		if c.Query.Get("kind") == "products" {
			<-release
		}
		return simpleChart(c.Query.Get("kind"))
	})
	p := open(t, w, "focus=d1")
	// a test that stops early lets the answer go, so the server can close
	// (after the page's own cleanups are registered, so it runs first)
	t.Cleanup(let)
	drawChart(p, "Services by port")
	expectChartTitle(p, "Chart ports")
	p.chartFromMenu("Software its services run")
	p.loc("#chartMsg").expectContains("Drawing software its services run, of acme.example")
	if got := chartTitle(p); got != "" {
		t.Errorf("the chart before it is still shown: %s", got)
	}
	let()
	expectChartTitle(p, "Chart products")
	p.loc("#chartMsg").expectHidden()
	p.noProblems()
}
