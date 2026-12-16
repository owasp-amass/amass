// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"strings"
	"testing"
	"time"
)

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
	// a point beside the line, off it by 12 pixels, clicked. The layout
	// places the two names anywhere, so the middle of the line may lie under
	// the details or a label: the point is the first along the line, either
	// side, where the drawing itself is on top. On a slow machine the
	// drawing's frames come seldom, so the labels, which the point is found
	// from, may trail it, and the layout may still be settling: the point is
	// found again and clicked until the click takes the relation, which the
	// page then asks for.
	before := len(w.called("relation"))
	missed := "no point beside the relation was on the drawing"
	p.waitForWithin(30*time.Second, func() (bool, string) {
		var at struct {
			X, Y  float64
			Found bool
			Over  string
		}
		p.eval(besideRelation, &at)
		if !at.Found {
			return false, missed + "; " + at.Over
		}
		p.mouseMove(at.X, at.Y, 1)
		p.clickAt(at.X, at.Y, 1)
		time.Sleep(300 * time.Millisecond)
		return len(w.called("relation")) > before, "a click beside the relation never took it"
	})
	p.details().expectContains("node")
	p.details().expectContains("www.acme.example")
	p.noProblems()
}

// besideRelation finds a point 12 pixels beside the line from the focus to
// www.acme.example where the 3D drawing is what a click reaches: Found is
// false, and Over says what covers the points, when there is none.
const besideRelation = `(() => {
  const mid = (id) => {
    const r = document.querySelector('.label3d[data-id="' + id + '"]').getBoundingClientRect();
    return [r.x + r.width / 2, r.y + r.height / 2];
  };
  const [ax, ay] = mid('d1');
  const [bx, by] = mid('d2');
  const len = Math.hypot(bx - ax, by - ay) || 1;
  const nx = -(by - ay) / len, ny = (bx - ax) / len;
  const canvas = document.querySelector('#graph3d canvas');
  const over = [];
  for (const t of [0.5, 0.4, 0.6, 0.3, 0.7, 0.25, 0.75]) {
    for (const side of [1, -1]) {
      const x = ax + (bx - ax) * t + nx * 12 * side;
      const y = ay + (by - ay) * t + ny * 12 * side;
      const el = document.elementFromPoint(x, y);
      if (el === canvas) return { X: x, Y: y, Found: true };
      over.push(el ? (el.id || el.className || el.tagName) : 'nothing');
    }
  }
  return { Found: false, Over: 'covered by ' + over.join(', ') };
})()`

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
