// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"math"
	"strings"
	"testing"
	"time"
)

// label3d is where an asset is on the screen: its name's anchor, which the
// label renderer puts on the asset.
func label3d(p *page, id string) (float64, float64) {
	b := p.loc(`.label3d[data-id="` + id + `"]`).box()
	return b.X + b.Width/2, b.Y + b.Height/2
}

func open3D(t *testing.T, w *world) *page {
	t.Helper()
	p := open(t, w, "focus=d1")
	p.menu("View")
	p.loc("#dims3").click()
	// the 3D library loads only now, and drawing WebGL in software with
	// other tests beside it can take several seconds to start
	canvas := p.loc("#graph3d canvas").first()
	p.waitForWithin(20*time.Second, func() (bool, string) { return canvas.visible(), "the 3D drawing never showed" })
	// the focus is named over its shape
	p.loc(`.label3d[data-id="d1"]`).expectText("acme.example")
	return p
}

func TestThreeDLook(t *testing.T) {
	w := newWorld()
	p := open3D(t, w)
	g := p.loc("#graph3d")
	p.waitFor(func() (bool, string) {
		look := g.attr("data-look")
		return look == "dark" || look == "light", "the 3D look is " + look
	})

	// the colour scheme chooses the look: control room, graphite or studio
	// light, kept in the address
	for _, c := range [][2]string{{"Studio light", "light"}, {"Graphite", "graphite"}, {"Control room", "dark"}} {
		p.menu("View")
		p.loc("#theme").selectOption(c[0])
		g.expectAttr("data-look", c[1])
		p.loc("html").expectAttr("data-theme", c[1])
	}
	p.menu("View")
	p.loc("#theme").selectOption("Graphite")
	p.expectHash("theme", "graphite")
	p.noProblems()
}

// forceClick clicks the middle of the first element, whatever covers it.
func (l *locator) forceClick() {
	b := l.box()
	l.p.clickAt(b.X+b.Width/2, b.Y+b.Height/2, 1)
}

func TestThreeDClickNearARelation(t *testing.T) {
	w := newWorld()
	p := open3D(t, w)
	// selecting the focus names what it joins: www.acme.example
	p.loc(`.label3d[data-id="d1"] span`).forceClick()
	p.details().role("button", "Bring in neighbours").first().expectVisible()
	time.Sleep(2500 * time.Millisecond)
	p.loc(`.label3d[data-id="d2"]`).expectCount(1)
	// a point beside the middle of the line, off it by 12 pixels. On a
	// slow machine the layout may still be settling and the drawing's
	// frames come seldom (the hover is found on the next frame), so the
	// point is found again, and the mouse moved to it by a pixel's
	// difference each time so that the page sees a move, until the cursor
	// says it is over the relation.
	var mx, my float64
	nudge := 0.0
	p.waitForWithin(20*time.Second, func() (bool, string) {
		ax, ay := label3d(p, "d1")
		bx, by := label3d(p, "d2")
		length := math.Hypot(bx-ax, by-ay)
		mx = (ax+bx)/2 - (by-ay)/length*12 + nudge
		my = (ay+by)/2 + (bx-ax)/length*12
		nudge = 0.5 - nudge
		p.mouseMove(mx, my, 1)
		cursor := p.callString("cursor", "graph3d")
		return cursor == "pointer", "the cursor over the relation is " + cursor
	})
	p.clickAt(mx, my, 1)
	p.details().expectContains("node")
	p.details().expectContains("www.acme.example")
	p.noProblems()
}

func TestThreeDSlowTurn(t *testing.T) {
	w := newWorld()
	p := open3D(t, w)
	turn := p.loc("#turn")
	turn.expectVisible()
	turn.click()
	turn.expectAttr("aria-pressed", "true")
	p.waitFor(func() (bool, string) {
		h := p.callString("hash")
		return strings.Contains(h, "turn=on"), "the address is " + h
	})
	p.press("t")
	turn.expectAttr("aria-pressed", "false")
	p.menu("View")
	p.loc("#dims2").click()
	turn.expectHidden()
}
