// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"testing"
	"time"
)

// drop is the drop-down of a menu of the menu bar.
func drop(p *page, name string) *locator {
	return p.loc("#menubar .menu").has(".mtop", name).first().loc(".mdrop")
}

func top(p *page, name string) *locator { return p.loc("#menubar .mtop").hasText(name).first() }

// menuProposals gives the world two pending proposals, and answers the
// questions as the server does.
func menuProposals(w *world) {
	w.proposals = []obj{
		{"id": "dup-1", "kind": "merge", "heading": "Acme Example and Example Vendor are one organization",
			"reason": "score 0.60", "assets": []any{w.node("org1"), w.node("org2")}},
		{"id": "own-2", "kind": "ownership", "heading": "Acme Example owns 198.51.100.0/24", "reason": "score 0.90",
			"assets": []any{w.node("org1"), w.node("nb1")}},
	}
	w.answers["confirm"] = answerFunc(func(c *call, _ *world) any {
		verb := "Reject"
		if c.Query.Get("decision") == "approve" {
			verb = "Approve"
		}
		return obj{"writes": true, "message": verb + " proposal " + c.Query.Get("id") + "?"}
	})
}

// The page shows the project's mark in its bar and in the browser's tab.
func TestPageCarriesTheMark(t *testing.T) {
	p := open(t, newWorld(), "")
	p.ready()
	p.waitFor(func() (bool, string) {
		var width int
		p.eval(`document.querySelector(".brand img.mark").naturalWidth`, &width)
		return width > 0, fmt.Sprintf("the mark is drawn %d pixels wide", width)
	})
	var icon string
	p.eval(`document.querySelector("link[rel=icon]").getAttribute("href")`, &icon)
	if icon != base+"/static/amass_icon.svg" {
		t.Errorf("the tab's icon is %q", icon)
	}
}

func TestMenuBarLeftPaneKeepsTheFilters(t *testing.T) {
	w := newWorld()
	p := open(t, w, "")
	count := regexp.MustCompile(`\s+\S*\d.*$`)
	var heads []string
	for _, h := range p.loc("#panel details.sect summary").texts() {
		heads = append(heads, count.ReplaceAllString(h, ""))
	}
	if want := []string{"Asset types", "Relations", "Belongs to", "Time"}; !slices.Equal(heads, want) {
		t.Errorf("the left pane's sections are %q, want %q", heads, want)
	}
	for _, id := range []string{"exportFormat", "chartDraw", "fillSect", "chartSect"} {
		p.loc("#" + id).expectCount(0)
	}
	p.loc("#menubar .mtop").expectTexts("File", "View", "Chart", "Go", "Window", "Help")
	// the controls are in their menus
	drop(p, "View").loc("#dims3").expectCount(1)
	drop(p, "View").loc("#theme").expectCount(1)
	drop(p, "View").loc("#layout").expectCount(1)
	drop(p, "Go").loc("#trail").expectCount(1)
	drop(p, "File").loc("[data-export]").expectCount(5)
	p.noProblems()
}

func TestMenuBarOpensAndCloses(t *testing.T) {
	w := newWorld()
	p := open(t, w, "")
	top(p, "File").click()
	drop(p, "File").expectVisible()
	// pointing at another menu while one is open opens that one
	top(p, "Chart").hover()
	drop(p, "Chart").expectVisible()
	drop(p, "File").expectHidden()
	drop(p, "Chart").role("menuitem", "").expectCount(15)
	p.loc("#chartCloseItem").expectDisabled()
	// pointing at another and clicking it, as a hand does, leaves it open
	top(p, "View").click()
	drop(p, "View").expectVisible()
	top(p, "Chart").click()
	drop(p, "Chart").expectVisible()
	g := p.loc("#graph").box()
	p.clickAt(g.X+560, g.Y+460, 1)
	drop(p, "Chart").expectHidden()
	top(p, "Go").click()
	top(p, "Go").click()
	drop(p, "Go").expectHidden()
	p.noProblems()
}

// Pointing at a menu while another is open opens it, and the click that
// follows keeps it open however slow the hand is; the next click closes it.
func TestMenuBarSlowHand(t *testing.T) {
	w := newWorld()
	p := open(t, w, "")
	top(p, "File").click()
	top(p, "Chart").hover()
	drop(p, "Chart").expectVisible()
	time.Sleep(900 * time.Millisecond)
	top(p, "Chart").click()
	time.Sleep(200 * time.Millisecond)
	drop(p, "Chart").expectVisible()
	top(p, "Chart").click()
	drop(p, "Chart").expectHidden()
	// a menu pointed at and left by Esc does not keep its click waiting
	top(p, "View").click()
	top(p, "Go").hover()
	drop(p, "Go").expectVisible()
	p.press("Escape")
	drop(p, "Go").expectHidden()
	top(p, "Go").click()
	drop(p, "Go").expectVisible()
	top(p, "Go").click()
	drop(p, "Go").expectHidden()
	p.noProblems()
}

func TestMenuBarByKeyboard(t *testing.T) {
	w := newWorld()
	p := open(t, w, "")
	p.press("Alt+KeyW")
	drop(p, "Window").expectVisible()
	p.loc("#winReview").expectFocused()
	p.press("ArrowDown")
	p.loc("#winSignals").expectFocused()
	p.press("ArrowUp")
	p.press("ArrowUp")
	p.loc("#winDetails").expectFocused()
	// the arrows do not move the drawing while a menu is open
	p.call("watchPans", nil)
	p.press("ArrowRight")
	drop(p, "Help").expectVisible()
	p.loc("#helpItem").expectFocused()
	p.press("Enter")
	p.loc("#help").expectVisible()
	drop(p, "Help").expectHidden()
	var panned int
	p.call("panned", &panned)
	if panned != 0 {
		t.Errorf("the arrows panned the drawing %d times", panned)
	}
	p.loc("#help dl.keys").first().expectContains("The review, signals, attack paths or reconcile window")
	p.press("Alt+KeyV")
	drop(p, "View").expectVisible()
	p.press("Escape")
	drop(p, "View").expectHidden()
	p.noProblems()
}

func TestMenuBarSingleKeys(t *testing.T) {
	w := newWorld()
	p := open(t, w, "")
	p.press("l")
	p.loc("#popLabels").expectChecked(false)
	p.press("l")
	p.loc("#popLabels").expectChecked(true)
	p.press("[")
	p.loc("#panel").expectHidden()
	p.menu("Window")
	p.loc("#winPanel").expectAttr("aria-checked", "false")
	p.loc("#winPanel").click()
	p.loc("#panel").expectVisible()
	p.press("]")
	p.loc("#details").expectHidden()
	p.press("]")
	p.press("d")
	p.loc("#dims3").expectAttr("aria-pressed", "true")
	// the 3D library loads only now, and drawing WebGL in software can take
	// some seconds to start
	canvas := p.loc("#graph3d canvas").first()
	p.waitForWithin(20*time.Second, func() (bool, string) { return canvas.visible(), "the 3D drawing never showed" })
	p.press("d")
	p.loc("#dims2").expectAttr("aria-pressed", "true")
	// keys typed into the search are the search's
	p.loc("#search").fill("d")
	p.loc("#dims2").expectAttr("aria-pressed", "true")
	p.noProblems()
}

func TestMenuBarGoMenu(t *testing.T) {
	w := newWorld()
	w.answers["footprint"] = answerFunc(func(_ *call, w *world) any {
		return obj{"root": w.node("d2"), "nodes": []any{w.node("ip1")}, "edges": []any{}, "total": 1}
	})
	p := open(t, w, "")
	p.details().loc(".drawnrels").role("button", "www.acme.example").first().click()
	p.details().loc("table").first().role("button", "www.acme.example").first().click()
	p.details().role("button", "Make focus").first().click()
	p.loc("#focus").expectContains("www.acme.example")

	p.press("b")
	p.loc("#focus").expectNotContains("www.")
	p.loc("#focus").expectContains("acme.example")
	p.details().loc("h2").expectText("acme.example")
	p.menu("Go")
	p.loc("#goBack").expectDisabled()

	p.press("Escape")
	p.details().loc(".drawnrels").role("button", "www.acme.example").first().click()
	p.details().loc("table").first().role("button", "www.acme.example").first().click()
	p.menu("Go")
	p.loc("#goTarget").expectText("www.acme.example")
	p.loc("#goFootprint").click()
	p.loc("#viewKey").expectVisible()
	p.loc("#fillNote").expectContains("What www.acme.example controls")
	if got := w.called("footprint")[0].Query.Get("id"); got != "d2" {
		t.Errorf("the view is of %q", got)
	}
	p.loc("#viewKeyClose").click()
	p.loc("#viewKey").expectHidden()
	p.noProblems()
}

func TestMenuBarReviewWindow(t *testing.T) {
	w := newWorld()
	menuProposals(w)
	p := open(t, w, "")
	p.press("r")
	p.loc("#reviewWin").expectVisible()
	p.loc("#ovProposals").expectChecked(true)
	p.loc("#proposalList li").expectCount(2)

	current := p.loc("#proposalList li.current")
	p.press("j")
	current.expectAttr("data-proposal", "dup-1")
	p.press("s")
	current.expectAttr("data-proposal", "own-2")
	p.details().loc(".decide").expectAttr("data-proposal", "own-2")
	p.press("k")
	current.expectAttr("data-proposal", "dup-1")

	p.press("x")
	p.details().loc("h2").expectText("Confirm the decision")
	p.details().expectContains("Reject proposal dup-1?")
	p.details().role("button", "Cancel").first().click()
	if n := len(w.called("decide")); n != 0 {
		t.Errorf("%d decisions were posted", n)
	}

	// the window is dragged by its bar, and stays where it was dropped
	at := p.loc("#reviewWin .winbar strong").box()
	p.mouseMove(at.X+5, at.Y+5, 1)
	p.mouseDown()
	p.mouseMove(at.X+125, at.Y+85, 5)
	p.mouseUp()
	moved := p.loc("#reviewWin").box()
	if math.Round(moved.X-at.X) <= 100 {
		t.Errorf("the window moved %.0f pixels across, want more than 100", moved.X-at.X)
	}
	p.waitFor(func() (bool, string) {
		return p.storage("amass-explorer-window-reviewWin") != "", "the window's place was not kept"
	})

	p.loc("#reviewClose").click()
	p.loc("#reviewWin").expectHidden()
	// the keys of the review act only while it is open
	p.press("a")
	time.Sleep(300 * time.Millisecond)
	p.details().expectContains("Nothing was decided.")
	p.noProblems()
}

func TestMenuBarFileExports(t *testing.T) {
	w := newWorld()
	w.answers["export"] = obj{"ok": true}
	p := open(t, w, "")
	catchDownloads(p)
	p.menu("File")
	format := "dot"
	p.loc(`[data-export="` + format + `"]`).click()
	p.waitFor(func() (bool, string) {
		d := downloads(p)
		return len(d) == 1 && d[0] == "amass-explorer."+format, "no amass-explorer file was offered"
	})
	drop(p, "File").expectHidden()
	if body, _ := w.called("export")[0].Body.(map[string]any); body["format"] != format {
		t.Errorf("the export posted the format %v", body["format"])
	}
	p.noProblems()
}

func TestMenuBarReviewWindowResize(t *testing.T) {
	w := newWorld()
	menuProposals(w)
	p := open(t, w, "")
	p.press("r")
	win := p.loc("#reviewWin")
	win.expectVisible()
	// the window grows when the proposals come in: it is measured, and its
	// grip found, once they have
	p.loc("#proposalList li").expectCount(2)
	before := win.box()

	// the grip in the lower right corner resizes it, in every browser; it
	// waits, naming it, while anything covers the grip
	grip := p.loc("#reviewWin .wingrip")
	grip.hover()
	g := grip.box()
	p.mouseDown()
	p.mouseMove(g.X+g.Width/2+160, g.Y+g.Height/2+100, 6)
	p.mouseUp()
	after := win.box()
	if after.Width <= before.Width+100 || after.Height <= before.Height+50 {
		t.Fatalf("the window is %.0f×%.0f, was %.0f×%.0f", after.Width, after.Height, before.Width, before.Height)
	}
	// the list grows with it
	if body := p.loc("#reviewWin .winbody").box(); body.Height <= after.Height-60 {
		t.Errorf("the list is %.0f high in a window %.0f high", body.Height, after.Height)
	}

	kept := func() map[string]float64 {
		var m map[string]float64
		_ = json.Unmarshal([]byte(p.storage("amass-explorer-window-reviewWin")), &m)
		return m
	}
	p.waitFor(func() (bool, string) {
		return kept()["width"] > before.Width+100, "the window's size was not kept"
	})

	// it opens again at that size, on the next visit too (the proposals are
	// still drawn, so it is open)
	p.reload()
	win.expectVisible()
	again := win.box()
	if !near(again.Width, after.Width, 3) || !near(again.Height, after.Height, 3) {
		t.Errorf("the window opened again at %.0f×%.0f, was %.0f×%.0f", again.Width, again.Height, after.Width,
			after.Height)
	}

	// never smaller than it can be used at
	p.call("setWidth", nil, "reviewWin", "50px")
	if width := win.box().Width; width < 279 {
		t.Errorf("the window was made %.0f wide", width)
	}

	p.loc("#reviewWin .winbar strong").dblclick()
	p.waitFor(func() (bool, string) {
		got := math.Round(win.box().Width)
		return got == math.Round(before.Width), "the window was not given back its own size"
	})
	if _, ok := kept()["width"]; ok {
		t.Error("the restored window still keeps a size")
	}
	p.noProblems()
}
