// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// pickServices adds two services to the world, not drawn at first.
func pickServices(w *world) {
	w.setNode("svc1", "Service", "198.51.100.7:443")
	w.setNode("svc2", "Service", "198.51.100.7:22")
	w.edge("e9", "ip1", "port", "svc1")
	w.edge("e10", "ip1", "port", "svc2")
}

// pickPorts is a chart of the lenses whose bars name the assets they count.
func pickPorts() obj {
	return obj{"kind": "ports", "subject": chartSubject, "title": "Services by port — acme.example",
		"unit": "services", "labels": []any{"443", "22", "80"},
		"series": []any{obj{"values": []any{2, 1, 1},
			"members": []any{[]any{"svc1", "d2"}, []any{"svc2"}, []any{}}}}}
}

// settle draws a chart from the Chart menu and waits for it to settle,
// once ECharts knows its marks.
func settle(p *page, name string) {
	p.t.Helper()
	p.chartFromMenu(name)
	p.loc("#chartBox canvas").first().expectVisible()
	p.waitFor(func() (bool, string) {
		var ok bool
		p.call("chartReady", &ok)
		return ok, "the chart never settled"
	})
	time.Sleep(700 * time.Millisecond)
}

// clickChart clicks the chart where a function of the page's helpers says:
// a point in the chart's pixels.
func clickChart(p *page, fn string, arg any) {
	p.t.Helper()
	var xy []float64
	p.call(fn, &xy, arg)
	if len(xy) != 2 {
		p.t.Fatalf("no place on the chart for %s %v", fn, arg)
	}
	b := p.loc("#chartBox").box()
	p.clickAt(b.X+xy[0], b.Y+xy[1], 1)
}

// clickPoint clicks where a point of series 0 is drawn.
func clickPoint(p *page, point ...any) {
	p.t.Helper()
	clickChart(p, "chartPoint", point)
}

// clickRowLabel clicks a row's label, left of the chart's grid.
func clickRowLabel(p *page, label string) {
	p.t.Helper()
	clickChart(p, "rowLabel", label)
}

// clickItem clicks the middle of the laid-out mark of series 0 named name
// (a node of the flow, a tile of the treemap, clicked on its name).
func clickItem(p *page, name string) {
	p.t.Helper()
	clickChart(p, "itemAt", name)
}

func expectLit(p *page, want string) {
	p.t.Helper()
	p.waitFor(func() (bool, string) {
		got := p.loc("#chartBox").attr("data-lit")
		return got == want, "the chart lights " + got + " marks, want " + want
	})
}

func askedIDs(w *world, request string) []string {
	var ids []string
	for _, c := range w.called(request) {
		ids = append(ids, c.Query.Get("id"))
	}
	return ids
}

func TestPickBarOfSeveralAssets(t *testing.T) {
	w := newWorld()
	pickServices(w)
	w.answers["chart"] = pickPorts()
	p := open(t, w, "focus=d1")
	settle(p, "Services by port")

	clickPoint(p, 1, "443")
	p.details().loc("h2").expectText("443")
	p.details().expectContains("2 assets")
	p.details().loc("li").expectCount(2)
	p.details().loc("li").first().expectContains("198.51.100.7:443")
	// the service not drawn was read and drawn; the name was drawn already
	ids := askedIDs(w, "asset")
	if !slices.Contains(ids, "svc1") || slices.Contains(ids, "d2") {
		t.Errorf("the assets read were %v", ids)
	}
	p.loc("#spotBar").expectVisible()
	p.loc("#spotLabel").expectText("443")
	expectLit(p, "1")

	// an asset of the list opens its details, and the chart lights its bar
	p.details().loc("li button").nth(1).click()
	p.details().loc("h2").expectText("www.acme.example")
	expectLit(p, "1")
	p.noProblems()
}

func TestPickBarOfOneAsset(t *testing.T) {
	w := newWorld()
	pickServices(w)
	w.answers["chart"] = pickPorts()
	p := open(t, w, "focus=d1")
	settle(p, "Services by port")

	clickPoint(p, 0.5, "22")
	p.details().loc("h2").expectText("198.51.100.7:22")
	p.loc("#spotBar").expectHidden()

	// a row's label picks what the row stands for
	clickRowLabel(p, "443")
	p.details().loc("h2").expectText("443")

	// a bar that stands for nothing stored says so
	clickPoint(p, 0.5, "80")
	p.loc("#chartNote").expectText("nothing stored stands behind 80")
	p.noProblems()
}

func TestPickSelectingLightsTheMarks(t *testing.T) {
	w := newWorld()
	pickServices(w)
	w.answers["chart"] = pickPorts()
	p := open(t, w, "focus=d1")
	settle(p, "Services by port")
	expectLit(p, "0")

	// a name the chart counts, found by search
	p.loc("#search").fill("www.acme")
	p.loc("#results li").first().click()
	p.details().loc("h2").expectText("www.acme.example")
	expectLit(p, "1")

	// one it does not count lights nothing
	p.loc("#search").fill("Example Vendor")
	p.loc("#results li").first().click()
	p.details().loc("h2").expectText("Example Vendor")
	expectLit(p, "0")
	p.noProblems()
}

func TestPickHostsGridAndCertificateDate(t *testing.T) {
	w := newWorld()
	pickServices(w)
	w.setNode("c1", "TLSCertificate", "old.acme.example")
	w.answers["chart"] = answerFunc(func(c *call, _ *world) any {
		if c.Query.Get("kind") == "hosts" {
			return obj{"kind": "hosts", "subject": chartSubject, "title": "Ports by host — acme.example",
				"unit": "ports", "labels": []any{}, "series": []any{},
				"matrix": obj{"rows": []any{"198.51.100.7"}, "columns": []any{"22", "443"},
					"cells":  []any{[]any{0, 0, 1}, []any{1, 0, 1}},
					"legend": obj{"1": "a port the service is expected on"}, "cell_members": []any{[]any{"svc2"}, []any{"svc1"}},
					"row_members": []any{[]any{"svc1", "svc2"}}}}
		}
		return obj{"kind": "expiry", "subject": chartSubject, "title": "Certificate expiry — acme.example",
			"unit": "certificates", "labels": []any{}, "series": []any{}, "warn_days": 30,
			"dates": []any{obj{"label": "old.acme.example", "group": "Example CA", "date": "2020-01-01", "id": "c1"}}}
	})
	p := open(t, w, "focus=d1")

	settle(p, "Ports by host")
	clickPoint(p, "443", "198.51.100.7")
	p.details().loc("h2").expectText("198.51.100.7:443")
	clickRowLabel(p, "198.51.100.7")
	p.details().loc("h2").expectText("198.51.100.7")
	p.details().loc("li").expectCount(2)

	settle(p, "Certificate expiry")
	clickPoint(p, "2020-01-01", "Example CA")
	p.details().loc("h2").expectText("old.acme.example")
	if !slices.Contains(askedIDs(w, "asset"), "c1") {
		t.Error("the certificate was not read")
	}
	p.noProblems()
}

func TestPickAtMostFifty(t *testing.T) {
	w := newWorld()
	var many []any
	for i := range 60 {
		id := "h" + strconv.Itoa(i)
		w.setNode(id, "FQDN", id+".acme.example")
		many = append(many, id)
	}
	w.answers["chart"] = obj{"kind": "types", "subject": chartSubject, "title": "Assets by type — acme.example",
		"unit": "assets", "labels": []any{"FQDN"}, "series": []any{obj{"values": []any{60}, "members": []any{many}}}}
	p := open(t, w, "focus=d1")
	settle(p, "Assets by type")

	clickPoint(p, 30, "FQDN")
	p.details().loc("h2").expectText("FQDN")
	p.details().expectContains("60 assets, 10 of them not drawn: one click brings in at most 50")
	n := 0
	host := regexp.MustCompile(`^h\d+$`)
	for _, id := range askedIDs(w, "asset") {
		if host.MatchString(id) {
			n++
		}
	}
	if n != 50 {
		t.Errorf("%d assets were read, want 50", n)
	}
	p.noProblems()
}

func TestPickChartsFromTheDrawing(t *testing.T) {
	w := newWorld()
	p := open(t, w, "focus=d1")

	// the owners treemap: an owner opens the owner
	settle(p, "By organization")
	owner := p.callString("ownerOf", "org1")
	if owner != "Acme Example" {
		t.Fatalf("the owners chart has %q for org1", owner)
	}
	clickItem(p, "Acme Example")
	p.details().loc("h2").expectText("Acme Example")

	// the review backlog: a kind stands for the assets its proposals are about
	w.set("proposals", obj{"proposals": []any{obj{"id": "own-1", "kind": "ownership", "heading": "x",
		"assets": []any{w.node("org1"), w.node("nb1")}}}, "kinds": obj{"ownership": 1}, "total": 1})
	settle(p, "Proposals to review")
	clickPoint(p, 0.5, "ownership")
	p.details().loc("h2").expectText("ownership")
	p.details().loc("li").expectCount(2)
	p.noProblems()
}

func TestPickNodeOfTheHostingFlow(t *testing.T) {
	w := newWorld()
	w.setNode("as1", "AutonomousSystem", "AS64500")
	w.answers["infrastructure"] = obj{
		"root": chartSubject,
		"nodes": []any{
			obj{"id": "ip1", "type": "IPAddress", "label": "198.51.100.7", "layer": "address", "stored": true},
			obj{"id": "nb1", "type": "Netblock", "label": "198.51.100.0/24", "layer": "network", "stored": true},
			obj{"id": "as1", "type": "AutonomousSystem", "label": "AS64500", "layer": "autonomous_system", "stored": true},
			obj{"id": "org2", "type": "Organization", "label": "Example Vendor", "layer": "provider", "stored": true},
		},
		"edges": []any{obj{"from": "nb1", "to": "ip1", "label": "contains"}, obj{"from": "as1", "to": "nb1", "label": "announces"},
			obj{"from": "nb1", "to": "org2", "label": "held_by", "derived": true}},
		"layers":  []any{"domain", "name", "address", "network", "autonomous_system", "provider"},
		"parties": obj{},
	}
	p := open(t, w, "focus=d1")
	settle(p, "Hosting")
	clickItem(p, "AS64500")
	p.details().loc("h2").expectText("AS64500")
	if !slices.Contains(askedIDs(w, "asset"), "as1") {
		t.Error("the autonomous system was not read")
	}
	// the parties are tied to their networks, past the system's column
	time.Sleep(700 * time.Millisecond)
	clickItem(p, "Example Vendor")
	p.details().loc("h2").expectText("Example Vendor")
	p.noProblems()
}

func TestPickMonthOfTheTimeline(t *testing.T) {
	w := newWorld()
	w.node("d1")["created_at"] = "2026-11-02T00:00:00Z"
	w.node("d2")["created_at"] = "2026-11-20T00:00:00Z"
	p := open(t, w, "focus=d1")
	settle(p, "First stored")

	clickPoint(p, "2026-11", 1)
	p.details().loc("h2").expectText("FQDN · 2026-11")
	p.details().loc("li").expectCount(2)
	p.noProblems()
}

// drawn is how many assets and relations are drawn.
func drawn(p *page) (int, int) {
	m := regexp.MustCompile(`Showing ([\d,]+) assets, ([\d,]+) relations`).FindStringSubmatch(p.loc("#shown").text())
	if m == nil {
		return -1, -1
	}
	a, _ := strconv.Atoi(strings.ReplaceAll(m[1], ",", ""))
	r, _ := strconv.Atoi(strings.ReplaceAll(m[2], ",", ""))
	return a, r
}

func expectDrawn(p *page, assets, relations int) {
	p.t.Helper()
	p.waitFor(func() (bool, string) {
		a, r := drawn(p)
		return a == assets && r == relations,
			fmt.Sprintf("%d assets and %d relations are drawn, want %d and %d", a, r, assets, relations)
	})
}

func TestPickServiceComesWithItsHost(t *testing.T) {
	w := newWorld()
	pickServices(w)
	w.answers["chart"] = pickPorts()
	p := open(t, w, "focus=d1")
	settle(p, "Services by port")
	assets, relations := drawn(p)

	// neither the service nor its address is drawn
	clickPoint(p, 0.5, "22")
	p.details().loc("h2").expectText("198.51.100.7:22")
	asked := askedIDs(w, "neighbors")
	if !slices.Contains(asked, "svc2") || slices.Contains(asked, "ip1") {
		t.Errorf("the neighbours asked for were of %v", asked)
	}
	// the service, its address, the service's port and the address's name
	expectDrawn(p, assets+2, relations+2)

	// a service whose address is drawn now brings nothing more with it
	clickPoint(p, 1, "443")
	p.details().loc("h2").expectText("443")
	expectDrawn(p, assets+3, relations+3)
	p.noProblems()
}
