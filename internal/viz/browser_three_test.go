// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"fmt"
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
	// the focus is named over its shape. The label is placed by the first
	// frames drawn, which come seldom on a slow machine: it is given as long
	// as the drawing was
	label := p.loc(`.label3d[data-id="d1"]`)
	p.waitForWithin(20*time.Second, func() (bool, string) {
		got := label.text()
		return got == "acme.example", fmt.Sprintf("the focus's 3D label has the text %q, want %q", got, "acme.example")
	})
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

// selectLabel clicks the asset a 3D label is of, which the label is anchored
// at, until the details pane shows it. The scene may still be settling when
// the label's place is read, so one click can land beside the asset.
func (p *page) selectLabel(id string) {
	p.t.Helper()
	label := p.loc(`.label3d[data-id="` + id + `"]`)
	name, title := label.text(), p.details().loc("h2")
	for attempt := 0; attempt < 8; attempt++ {
		// the library takes a click as what its last frame found there
		if label.count() == 1 {
			at := label.box()
			p.mouseMove(at.X, at.Y, 1)
			p.eval(afterFrames, nil)
		}
		label.forceClick()
		for deadline := time.Now().Add(1500 * time.Millisecond); time.Now().Before(deadline); {
			if title.count() == 1 && title.text() == name {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	p.t.Fatalf("clicking %s, %q, did not select it: the details are of %q", id, name, title.first().text())
}

func TestThreeDClickNearARelation(t *testing.T) {
	w := newWorld()
	p := open3D(t, w)
	// selecting the focus names what it joins: www.acme.example
	p.selectLabel("d1")
	time.Sleep(2500 * time.Millisecond)
	p.loc(`.label3d[data-id="d2"]`).expectCount(1)
	clickRelation(p, "d1", "d2", "node")
	// the relation is read: its type is the server's answer
	p.details().expectContains("Relation · SimpleRelation")
	if len(w.called("relation")) == 0 {
		t.Error("the relation was shown without being read")
	}
	p.details().expectContains("www.acme.example")
	p.noProblems()
}

// clickRelation clicks beside the relations of two assets, each the focus or
// a neighbour of it, until the relation of the wanted label is taken.
func clickRelation(p *page, from, to, want string) {
	p.t.Helper()
	// a point beside the line, off it by 12 pixels, clicked. The layout
	// places the two names anywhere, so the middle of the line may lie under
	// the details or a label: the points are those along the line, either
	// side, where the drawing itself is on top. The library takes a click as
	// whatever its last frame found under the pointer, and on a slow machine
	// frames come seldom, so the click waits for frames after the pointer
	// moves. A relation seen nearly end-on is too short on the screen to
	// click beside without touching an asset's shape: the view is turned
	// until it is long enough. A click that took something else tries the
	// next point, until one takes the relation: its details are shown,
	// then read from the server.
	attempt := 0
	p.waitForWithin(45*time.Second, func() (bool, string) {
		var at struct {
			Points [][2]float64
			Length float64
			Over   string
		}
		// a click that takes a relation puts the neighbours' names away
		for _, id := range []string{from, to} {
			if p.loc(`.label3d[data-id="`+id+`"]`).count() == 0 {
				p.selectLabel("d1")
				p.eval(afterFrames, nil)
			}
		}
		p.eval(fmt.Sprintf(besideRelation, from, to), &at)
		if at.Length < 100 {
			turnView(p)
			return false, fmt.Sprintf("the relation was %.0f pixels long on the screen", at.Length)
		}
		if len(at.Points) == 0 {
			return false, "no point beside the relation was on the drawing; " + at.Over
		}
		pt := at.Points[attempt%len(at.Points)]
		attempt++
		p.mouseMove(pt[0], pt[1], 1)
		p.eval(afterFrames, nil)
		p.clickAt(pt[0], pt[1], 1)
		p.eval(afterFrames, nil)
		took := p.loc("#details h2").first().text()
		return took == want, fmt.Sprintf("%d clicks beside the relation never took %q; the last took %q",
			attempt, want, took)
	})
}

// besideRelation finds the points beside the line between two assets, middle
// first, where the 3D drawing is what a click reaches: 12 pixels off it. It
// says how long the line is on the screen, and Over what covers the points
// that are not on the drawing.
const besideRelation = `(() => {
  const mid = (id) => {
    const r = document.querySelector('.label3d[data-id="' + id + '"]').getBoundingClientRect();
    return [r.x + r.width / 2, r.y + r.height / 2];
  };
  const [ax, ay] = mid(%q);
  const [bx, by] = mid(%q);
  const length = Math.hypot(bx - ax, by - ay);
  const len = length || 1;
  const nx = -(by - ay) / len, ny = (bx - ax) / len;
  const canvas = document.querySelector('#graph3d canvas');
  const points = [];
  const over = [];
  for (const t of [0.5, 0.4, 0.6, 0.3, 0.7]) {
    for (const off of [12, -12]) {
      const x = ax + (bx - ax) * t + nx * off;
      const y = ay + (by - ay) * t + ny * off;
      const hit = document.elementFromPoint(x, y);
      if (hit === canvas) points.push([x, y]);
      else over.push(hit ? (hit.getAttribute('id') || hit.getAttribute('class') || hit.tagName) : 'nothing');
    }
  }
  return { Points: points, Length: length, Over: 'covered by ' + over.join(', ') };
})()`

// afterFrames waits for the drawing to draw a few frames, and for the
// library's look under the pointer, which it makes at most every 50ms, to
// have been made since.
const afterFrames = `new Promise((done) => {
  const frame = (n) => (n ? requestAnimationFrame(() => frame(n - 1)) : setTimeout(done, 0));
  requestAnimationFrame(() => setTimeout(() => frame(3), 80));
})`

// turnView drags across the top right corner of the 3D drawing, clear of
// the overview map and the buttons, which turns the view a little.
func turnView(p *page) {
	g := p.loc("#graph3d").box()
	x, y := g.X+g.Width-200, g.Y+40
	p.mouseMove(x, y, 1)
	p.mouseDown()
	p.mouseMove(x+120, y+30, 8)
	p.mouseUp()
	p.eval(afterFrames, nil)
}

// The 3D drawing turns as far as it is dragged: over the top, upside down
// and round to upright again. Fitting it sets it upright from any way up.
func TestThreeDTurnsWithoutLimit(t *testing.T) {
	w := newWorld()
	p := open3D(t, w)
	g := p.loc("#graph3d")
	// drag pulls the drawing down the height of the view, beside its middle
	drag := func() {
		b := g.box()
		x := b.X + b.Width*0.55
		p.mouseMove(x, b.Y+60, 1)
		p.mouseDown()
		p.mouseMove(x, b.Y+b.Height-60, 12)
		p.mouseUp()
		p.eval(afterFrames, nil)
	}
	until := func(want string) {
		t.Helper()
		p.waitForWithin(60*time.Second, func() (bool, string) {
			drag()
			got := g.attr("data-upright")
			return got == want, fmt.Sprintf("dragging down left data-upright=%q, want %q", got, want)
		})
	}
	until("false")
	until("true")
	until("false")
	p.press("0")
	g.expectAttr("data-upright", "true")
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

// In 3D, what 2D rings is ringed too, in the same colours: the assets a
// reconcile file names, by kind, and what is new.
func TestThreeDRings(t *testing.T) {
	w := newWorld()
	w.nodes["d2"]["created_at"] = time.Now().UTC().Format(time.RFC3339)
	p := open3D(t, w)
	g := p.loc("#graph3d")
	p.openFile("#diffFile", "acme-differences.jsonl", differences)
	// acme.example disagrees with the inventory; www.acme.example is not in
	// it. The drawing is updated by frames, which come seldom on a slow
	// machine: it is given as long as the drawing was
	p.waitForWithin(20*time.Second, func() (bool, string) {
		got := g.attr("data-ringed")
		return got == "#eab308:1 #f97316:1", fmt.Sprintf("#graph3d has data-ringed=%q", got)
	})

	p.loc("#diffRing").uncheck()
	g.expectAttr("data-ringed", "")

	p.openSection("Time")
	p.loc("#newSince").selectOption("a day ago")
	g.expectAttr("data-ringed", "#06b6d4:1")
	p.noProblems()
}
