// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// toAsset goes from the focus's details to an asset one relation away: the
// drawn relation's details, then the asset at its other end. re matches the
// asset's name.
func toAsset(p *page, re string) {
	p.t.Helper()
	p.details().loc(".drawnrels").roleRe("button", re).first().click()
	p.details().expectContains("Relation · SimpleRelation")
	p.details().loc("table").first().roleRe("button", re).first().click()
}

// calledWith reports whether a request of the kind was made with a query
// parameter set to the value.
func calledWith(w *world, request, key, value string) bool {
	return slices.ContainsFunc(w.called(request), func(c *call) bool { return c.Query.Get(key) == value })
}

func TestExplorerOpensOnItsSubject(t *testing.T) {
	w := newWorld()
	p := open(t, w, "")

	p.details().loc("h2").expectText("acme.example")
	p.details().expectContains("FQDN · d1")
	p.details().expectContains("Belongs to Acme Example")
	p.loc("#assetTotal").expectText("6")
	p.loc("#relationTotal").expectText("3")
	// the focus's neighbours were brought in, and their owners asked for
	if !calledWith(w, "neighbors", "id", "d1") {
		t.Error("the focus's neighbours were not asked for")
	}
	p.waitFor(func() (bool, string) { return len(w.called("owners")) > 0, "no owners were asked for" })
	// every request but a decision, an export, a lookup and the relations of
	// a whole drawing is a GET
	for _, c := range w.allCalls() {
		if c.Method != "GET" && c.Request != "links" {
			t.Errorf("%s was a %s", c.Request, c.Method)
		}
	}
	p.noProblems()
}

func TestExplorerRelationLeadsToItsOtherEnd(t *testing.T) {
	w := newWorld()
	p := open(t, w, "")

	p.details().loc(".drawnrels").role("button", "www.acme.example").first().click()
	p.details().loc("h2").expectText("node")
	p.details().expectContains("Relation · SimpleRelation")
	if got := w.called("relation")[0].Query.Get("id"); got != "e1" {
		t.Errorf("the relation asked for is %q", got)
	}
	p.details().loc("table").first().role("button", "www.acme.example").first().click()
	p.details().loc("h2").expectText("www.acme.example")
	p.details().role("button", "Make focus").first().click()
	p.loc("#focus").expectContains("www.acme.example")
	p.expectHash("focus", "d2")
	p.noProblems()
}

func TestExplorerSearch(t *testing.T) {
	w := newWorld()
	p := open(t, w, "")

	p.loc("#search").fill("198.51")
	hits := p.loc("#results li")
	hits.expectCount(2)
	hits.first().expectContains("198.51.100.7")
	hits.hasText("198.51.100.0/24").first().click()
	p.details().loc("h2").expectText("198.51.100.0/24")
	if got := w.called("search")[0].Query.Get("q"); got != "198.51" {
		t.Errorf("searched for %q", got)
	}

	p.loc("#search").fill("nothing-like-this")
	p.loc("#results").expectContains("Nothing matches.")
	p.noProblems()
}

func TestExplorerAddressKeepsTheFocus(t *testing.T) {
	w := newWorld()
	p := open(t, w, "focus=nb1")
	p.details().loc("h2").expectText("198.51.100.0/24")
	// the address's asset was asked for, not the link's subject
	if n := len(w.called("start")); n != 0 {
		t.Errorf("the link's subject was asked for %d times", n)
	}
}

func TestExplorerLabelIsText(t *testing.T) {
	w := newWorld()
	w.node("d2")["label"] = `<img src=x onerror="window.pwned=1">www.acme.example`
	p := open(t, w, "")

	toAsset(p, `www\.acme\.example`)
	p.details().loc("h2").expectContains("<img src=x")
	if n := p.loc("#details img, #panel img").count(); n != 0 {
		t.Errorf("%d images were made from a label", n)
	}
	var pwned any
	p.call("pwned", &pwned)
	if pwned != nil {
		t.Error("a label ran as markup")
	}
	p.noProblems()
}

func TestExplorerRefusedRequestIsShown(t *testing.T) {
	w := newWorld()
	p := open(t, w, "")
	w.set("relation", reply{500, obj{"error": "the database did not answer"}})
	p.details().loc(".drawnrels").role("button", "www.acme.example").first().click()
	p.details().loc(".error").expectText("the database did not answer")
}

// drawnName is how a drawn asset's name is drawn: whether it shows at all, and
// at any zoom.
func drawnName(p *page, id string) (shown, always bool) {
	var n struct{ Opacity, Smallest float64 }
	p.call("drawnName", &n, id)
	return n.Opacity > 0, n.Opacity > 0 && n.Smallest == 0
}

func pointAt(p *page, id string, on bool) {
	var ok bool
	p.call("pointAt", &ok, id, on)
}

// Off, the names around the selection are gone, at any zoom and while the
// pointer is on it; the focus, the selection and what is pointed at keep
// theirs.
func TestExplorerLabelsAroundTheSelection(t *testing.T) {
	w := newWorld()
	p := open(t, w, "focus=d1")
	check := func(when string, want bool) {
		t.Helper()
		p.waitFor(func() (bool, string) {
			shown, _ := drawnName(p, "d2")
			return shown == want, when + ": the neighbour's name shown is not " + strconv.FormatBool(want)
		})
		pointAt(p, "d1", true)
		if shown, always := drawnName(p, "d2"); shown != want || always != want {
			t.Errorf("%s, pointed at the selection: the neighbour's name shows %v, always %v", when, shown, always)
		}
		pointAt(p, "d1", false)
		if shown, _ := drawnName(p, "d1"); !shown {
			t.Errorf("%s: the selection has no name", when)
		}
		pointAt(p, "d2", true)
		if shown, _ := drawnName(p, "d2"); !shown {
			t.Errorf("%s: what is pointed at has no name", when)
		}
		pointAt(p, "d2", false)
	}
	p.menu("View")
	b := p.loc("#popLabels")
	b.expectChecked(true)
	check("on", true)

	b.uncheck()
	check("off", false)
	if got := p.storage("amass-explorer-labels"); got != "off" {
		t.Errorf("the choice kept is %q", got)
	}

	// another colour scheme keeps it off, and so does the next visit
	p.menu("View")
	p.loc("#theme").selectOption("Studio light")
	check("another colour scheme", false)
	p.reload()
	p.menu("View")
	p.loc("#popLabels").expectChecked(false)
	check("the next visit", false)

	p.loc("#popLabels").check()
	check("on again", true)
	p.noProblems()
}

// The lines are long enough to follow, in each layout that draws them.
func TestExplorerLinesAreLong(t *testing.T) {
	p := open(t, newWorld(), "focus=d1")
	p.menu("View")
	for _, layout := range []string{"force", "radial", "hierarchy"} {
		p.loc("#layout").selectOption(layout)
		p.waitFor(func() (bool, string) {
			var n float64
			p.call("lineLength", &n, "d1", "d2")
			return n >= 90, fmt.Sprintf("the %s layout's line is %.0f long", layout, n)
		})
	}
	p.noProblems()
}

// shown is how many assets the drawing shows.
func shown(p *page) int {
	text := p.loc("#shown").text()
	i := strings.Index(text, "Showing ")
	if i < 0 {
		return -1
	}
	f := strings.Fields(text[i+len("Showing "):])
	if len(f) == 0 {
		return -1
	}
	n, err := strconv.Atoi(strings.ReplaceAll(f[0], ",", ""))
	if err != nil {
		return -1
	}
	return n
}

func expectShown(p *page, n int) {
	p.t.Helper()
	p.waitFor(func() (bool, string) {
		got := shown(p)
		return got == n, "the drawing shows " + strconv.Itoa(got) + " assets, want " + strconv.Itoa(n)
	})
}

func finding(f obj) obj {
	out := obj{"decision": "review", "score": 40, "nodes": []any{}, "edges": []any{}, "notes": []any{},
		"signals": []any{obj{"id": "reverse-dns", "title": "Reverse DNS names its domain", "strength": "supporting"}}}
	for k, v := range f {
		out[k] = v
	}
	return out
}

func TestExplorerOverlayDrawsANamedAssetOnce(t *testing.T) {
	w := newWorld()
	// the same block twice: once as the stored asset, once by its name only
	w.answers["signals"] = answerFunc(func(_ *call, w *world) any {
		return obj{"org": w.node("org1"), "decisions": obj{"expand": 1, "review": 1},
			"findings": []any{finding(obj{"id": "nb1", "name": "198.51.100.0/24", "type": "Netblock",
				"decision": "expand"}), finding(obj{"name": "198.51.100.0/24", "type": "Netblock"})}}
	})
	p := open(t, w, "focus=d1")
	expectShown(p, 2)

	p.overlay("Signals")
	p.loc("#sigNetworks").check()
	p.loc("#rings li.head").first().expectContains("Related networks")
	// the organization and the block are added, and the block once
	expectShown(p, 4)
	p.noProblems()
}

func TestExplorerAssetTakesItsStandInsPlace(t *testing.T) {
	w := newWorld()
	w.answers["signals"] = answerFunc(func(_ *call, w *world) any {
		return obj{"org": w.node("org1"), "decisions": obj{"review": 1},
			"findings": []any{finding(obj{"name": "203.0.113.0/24", "type": "Netblock"})}}
	})
	p := open(t, w, "focus=d1")
	p.overlay("Signals")
	p.loc("#sigNetworks").check()
	expectShown(p, 4)

	// the stored block becomes the focus, found by search
	w.change(func() { w.setNode("nb2", "Netblock", "203.0.113.0/24") })
	p.loc("#search").fill("203.0.113")
	p.loc("#results li").first().click()
	p.loc("#details h2").expectText("203.0.113.0/24")
	time.Sleep(500 * time.Millisecond)
	// the block took the stand-in's place: no more assets than before
	if got := shown(p); got != 4 {
		t.Errorf("the drawing shows %d assets, want 4", got)
	}
	p.noProblems()
}
