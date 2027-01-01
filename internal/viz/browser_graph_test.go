// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"strings"
	"testing"

	"github.com/chromedp/chromedp"
)

// graph runs a script in the explorer that the web interface holds in its
// frame, with its document as d and its drawing as cy.
func (p *page) graph(script string, out any) {
	p.t.Helper()
	p.eval(`(() => {
		const d = document.getElementById("graphFrame").contentWindow.document;
		const cy = d.getElementById("graph")._cyreg.cy;
		`+script+`
	})()`, out)
}

// graphAt waits until the Graph page is shown, focused on an asset whose
// details are written, and nothing moves any more.
func (p *page) graphAt(focus string) {
	p.t.Helper()
	p.loc("#graphFrame").expectVisible()
	p.waitFor(func() (bool, string) {
		var drawn bool
		p.eval(`(() => {
			const w = document.getElementById("graphFrame").contentWindow;
			const g = w.document.getElementById("graph");
			const cy = g && g._cyreg && g._cyreg.cy;
			return Boolean(cy && cy.nodes(".focus").length && !cy.animated() && !cy.nodes(":animated").length &&
				w.document.querySelector("#details h2") && location.hash === w.location.hash);
		})()`, &drawn)
		return drawn && p.hash("focus") == focus, "the graph was never drawn at " + focus
	})
}

// intoGraph follows a page's link to its Graph page, and then opens the
// explorer there without its frame, as the tests of it find it.
func (p *page) intoGraph() {
	p.t.Helper()
	p.loc("#graphFrame").expectVisible()
	p.load(strings.TrimPrefix(p.callString("hash"), "#"))
}

// drawing is what the user left in the Graph page: what is drawn, where it
// is, what is selected and the address, which holds the View options.
const drawing = `return JSON.stringify({ at: cy.nodes().jsons().map(({ data, position, classes }) => [data, position, classes]),
	zoom: cy.zoom(), pan: cy.pan(), details: d.querySelector("#details h2").textContent,
	trail: d.getElementById("trail").textContent, address: location.hash });`

// Going to another page and back finds the graph as it was left: what is
// drawn, where, and the View options. A link to an asset goes to it in that
// drawing, and changes none of them.
func TestGraphIsAsItWasLeft(t *testing.T) {
	w := newWorld()
	withRuns(w)
	p := openApp(t, w, "dashboard")
	menu := func(page string) { p.loc(`.rail a[data-page="` + page + `"]`).click() }

	menu("graph")
	p.waitFor(func() (bool, string) { return p.hash("focus") != "", "the graph never began" })
	first := p.hash("focus")
	p.graphAt(first)
	p.loc(".rail.slim a").expectCount(10)
	p.loc(`.rail a[data-page="graph"]`).expectAttr("aria-current", "page")
	p.loc("#search").expectHidden()

	p.graph(`const set = (id, v) => { const e = d.getElementById(id); e.value = v; e.dispatchEvent(new Event("change")); };
		set("limit", "700");
		set("layout", "radial");`, nil)
	p.expectHash("layout", "radial")
	p.graphAt(first)
	// the new layout is arranged: the drawing is the same for a while
	var left, now string
	same := 0
	p.waitFor(func() (bool, string) {
		p.graph(drawing, &now)
		if same++; now != left {
			left, same = now, 0
		}
		return same == 20, "the drawing never came to rest"
	})
	// numbers, as the drawing takes no object of another document
	p.graph(`cy.nodes()[1].position("x", 1234); cy.zoom(0.7); cy.pan("x", 31);`, nil)
	p.graph(drawing, &left)
	read := len(w.called("neighbors"))

	menu("review")
	p.loc("#page h1").expectText("Review")
	p.loc("#graphFrame").expectHidden()
	p.loc("#search").expectVisible()
	menu("graph")
	p.graphAt(first)
	if p.graph(drawing, &now); now != left {
		t.Errorf("the graph was left as\n%s\nand found as\n%s", left, now)
	}
	if again := len(w.called("neighbors")); again != read {
		t.Errorf("coming back read the neighbours again (%d times)", again-read)
	}

	// the browser's Back returns to the page before, and then to the graph
	p.eval(`history.back()`, nil)
	p.loc("#page h1").expectText("Review")
	p.eval(`history.back()`, nil)
	p.graphAt(first)
	if p.graph(drawing, &now); now != left {
		t.Errorf("Back found the graph as\n%s\nleft as\n%s", now, left)
	}

	// a link to the focus leaves the drawing where it is
	menu("assets")
	p.eval(`location.href = "#focus=`+first+`"`, nil)
	p.graphAt(first)
	var x float64
	if p.graph(`return cy.nodes()[1].position("x");`, &x); x != 1234 {
		t.Errorf("a link to the focus moved an asset to %v", x)
	}

	// an asset found by the search is gone to, in the same drawing
	menu("assets")
	p.loc("#search").fill("198.51.100.7")
	p.loc("#results li").expectCount(1)
	p.press("Enter")
	p.graphAt("ip1")
	p.expectHash("layout", "radial")
	p.expectHash("limit", "700")
	var kept bool
	if p.graph(`return cy.getElementById(`+jsString(first)+`).nonempty();`, &kept); !kept {
		t.Error("the link took away what was drawn")
	}

	// the page read again keeps the address the graph had, whatever page is
	// shown, and a link in a new tab opens with the View options chosen last
	menu("review")
	p.loc("#page h1").expectText("Review")
	if err := chromedp.Do(p.ctx, chromedp.Reload()); err != nil {
		t.Fatal(err)
	}
	p.loc("#page h1").expectText("Review")
	menu("graph")
	p.graphAt("ip1")
	p.expectHash("limit", "700")
	p.eval(`sessionStorage.clear(); location.href = "#focus=d2"; location.reload()`, nil)
	p.graphAt("d2")
	p.expectHash("layout", "radial")
	p.expectHash("limit", "700")
	p.noProblems()
}

// A link whose type the filters hide shows the asset all the same, and one to
// a proposal draws it in the graph that is there.
func TestGraphLinkToAHiddenType(t *testing.T) {
	w := newWorld()
	withRuns(w)
	p := openApp(t, w, "dashboard")
	p.eval(`location.href = "#focus=d2&layout=force&hide=IPAddress"`, nil)
	p.graphAt("d2")
	if got := p.hash("hide"); got != "IPAddress" {
		t.Fatalf("hidden: %q", got)
	}
	p.eval(`location.href = "#focus=ip1"`, nil)
	p.graphAt("ip1")
	p.waitFor(func() (bool, string) {
		return !strings.Contains(p.hash("hide"), "IPAddress"), "the asset asked for stayed hidden"
	})

	p.loc(`.rail a[data-page="review"]`).click()
	p.loc(`.ask[data-id="own-2"]`).getText("Graph").click()
	p.graphAt("nb1")
	p.waitFor(func() (bool, string) {
		var drawn bool
		p.graph(`return cy.getElementById("prop:own-2").nonempty();`, &drawn)
		return drawn, "the proposal's line is not drawn"
	})
	p.noProblems()
}
