// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"testing"
)

// The drawing holds 2,000 assets unless the link says otherwise.
func TestDrawingLimit(t *testing.T) {
	w := newWorld()
	p := open(t, w, "")
	var limit string
	p.loc("#limit").prop("value", &limit)
	if limit != "2000" {
		t.Errorf("the drawing limit is %s", limit)
	}
	p.expectHash("limit", "2000")
}

// A large drawing is arranged by its relations: every asset has a place of
// its own, what is related is near, parts with no relation between them
// stay in sight, and the same drawing gives the same places.
func TestForceArrangesALargeDrawing(t *testing.T) {
	w := newWorld()
	p := open(t, w, "")
	var got struct {
		Finite, Same             bool
		Places, Assets           int
		Linked, Any, Apart, Wide float64
	}
	// 20 hubs of 100, in two parts, all from one place
	p.eval(`(() => {
		const N = 2000;
		const nodes = Array.from({ length: N }, () => ({ x: 5, y: 5 }));
		const links = [];
		for (let i = 1; i < N; i++) {
			if (i === 10) continue;
			links.push([i, i < 20 ? (i < 10 ? 0 : 10) : i % 20]);
		}
		const at = window.AmassForce.positions(nodes, links, 100);
		const again = window.AmassForce.positions(nodes, links, 100);
		const each = (list, f) => Array.from(list, f);
		const d = (a, b) => Math.hypot(at[a].x - at[b].x, at[a].y - at[b].y);
		const mean = (l) => l.reduce((s, v) => s + v, 0) / l.length;
		return { Finite: at.every((p) => Number.isFinite(p.x) && Number.isFinite(p.y)), Assets: at.length,
			Same: at.every((p, i) => p.x === again[i].x && p.y === again[i].y),
			Places: new Set(each(at, (p) => Math.round(p.x) + ',' + Math.round(p.y))).size,
			Linked: mean(each(links, ([a, b]) => d(a, b))), Any: mean(each(at, (p, i) => d(i, (i * 7 + 3) % N))),
			Apart: d(0, 10), Wide: Math.max(...each(at, (p) => p.x)) - Math.min(...each(at, (p) => p.x)) };
	})()`, &got)
	if !got.Finite || !got.Same || got.Places < got.Assets*95/100 {
		t.Errorf("arranged as %+v", got)
	}
	if got.Linked*3 > got.Any || got.Apart > got.Wide || got.Wide > 40000 {
		t.Errorf("what is related is not near, or a part went out of sight: %+v", got)
	}

	// one asset, and none, have a place too
	var few int
	p.eval(`window.AmassForce.positions([], [], 100).length + window.AmassForce.positions([{ x: 1, y: 2 }], [], 100).length`, &few)
	if few != 1 {
		t.Errorf("%d places were given to one asset", few)
	}
	p.noProblems()
}
