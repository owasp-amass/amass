// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// The force arrangement of a large drawing. Every asset pushes the others
// away and every relation pulls its two together, as in Cytoscape's own
// force layout, which weighs every pair and so takes four times as long for
// twice the assets. Here what is far away pushes as one (Barnes and Hut's
// method, on a tree of squares), so thousands settle in about a second.
(function () {
  'use strict';

  // FAR is how small, against its distance, a square is to push as one;
  // PUSH the strength of an asset's push, for relations of length one; HOLD
  // the pull to the middle, which keeps parts with no relation between them
  // in sight; DRAG what is left of a movement at each step.
  const FAR = 0.9;
  const PUSH = 0.35;
  const HOLD = 0.045;
  const DRAG = 0.6;

  // positions gives each of the nodes [{x, y}] a place, from where they are.
  // links are pairs of indexes into nodes, and length the length a relation
  // rests at. The same drawing always gives the same places.
  function positions(nodes, links, length) {
    const n = nodes.length;
    const x = new Float64Array(n);
    const y = new Float64Array(n);
    const vx = new Float64Array(n);
    const vy = new Float64Array(n);
    // assets at one place would never part: each is moved a little, by its
    // number and not by chance
    nodes.forEach((p, i) => {
      const a = i * 2.399963;
      const r = Math.sqrt(i + 1) * length * 0.05;
      x[i] = (Number.isFinite(p.x) ? p.x : 0) + r * Math.cos(a);
      y[i] = (Number.isFinite(p.y) ? p.y : 0) + r * Math.sin(a);
    });
    const degree = new Float64Array(n);
    links.forEach(([a, b]) => { degree[a]++; degree[b]++; });

    // the tree: each square has four children, the number of assets in it
    // and their middle, or one asset
    const most = 8 * n + 64;
    const child = new Int32Array(4 * most);
    const count = new Float64Array(most);
    const midX = new Float64Array(most);
    const midY = new Float64Array(most);
    const body = new Int32Array(most);
    const size = new Float64Array(most);
    const stack = new Int32Array(most);
    let used = 0;
    const square = (width) => {
      child.fill(0, 4 * used, 4 * used + 4);
      count[used] = midX[used] = midY[used] = 0;
      body[used] = -1;
      size[used] = width;
      return used++;
    };

    function build() {
      let left = Infinity;
      let top = Infinity;
      let right = -Infinity;
      let bottom = -Infinity;
      for (let i = 0; i < n; i++) {
        left = Math.min(left, x[i]);
        right = Math.max(right, x[i]);
        top = Math.min(top, y[i]);
        bottom = Math.max(bottom, y[i]);
      }
      const width = Math.max(right - left, bottom - top, 1);
      used = 0;
      square(width);
      for (let i = 0; i < n; i++) insert(i, left, top, width);
    }

    function insert(i, left, top, width) {
      let at = 0;
      let moving = -1;
      for (;;) {
        const inside = count[at];
        midX[at] = (midX[at] * inside + x[i]) / (inside + 1);
        midY[at] = (midY[at] * inside + y[i]) / (inside + 1);
        count[at] = inside + 1;
        if (inside === 0) {
          body[at] = i;
          return;
        }
        width /= 2;
        if (used + 2 > most || width < 1e-3) return; // as good as one place
        moving = body[at];
        if (moving >= 0) {
          // the one asset here goes a square down
          const q = (x[moving] >= left + width ? 1 : 0) + (y[moving] >= top + width ? 2 : 0);
          const c = square(width);
          child[4 * at + q] = c;
          count[c] = 1;
          midX[c] = x[moving];
          midY[c] = y[moving];
          body[c] = moving;
          body[at] = -1;
        }
        const q = (x[i] >= left + width ? 1 : 0) + (y[i] >= top + width ? 2 : 0);
        if (q & 1) left += width;
        if (q & 2) top += width;
        if (!child[4 * at + q]) child[4 * at + q] = square(width);
        at = child[4 * at + q];
      }
    }

    const push = PUSH * length * length;
    function pushed(i, heat) {
      let depth = 0;
      stack[depth++] = 0;
      while (depth) {
        const at = stack[--depth];
        if (body[at] === i && count[at] === 1) continue;
        const dx = x[i] - midX[at];
        const dy = y[i] - midY[at];
        const d2 = Math.max(dx * dx + dy * dy, 1);
        if (body[at] >= 0 || size[at] * size[at] < FAR * FAR * d2) {
          const f = (push * count[at] * heat) / d2;
          vx[i] += dx * f;
          vy[i] += dy * f;
          continue;
        }
        for (let q = 0; q < 4; q++) if (child[4 * at + q]) stack[depth++] = child[4 * at + q];
      }
    }

    const steps = n > 2500 ? 150 : 250;
    const cool = Math.pow(0.002, 1 / steps);
    for (let step = 0, heat = 1; step < steps; step++, heat *= cool) {
      for (let l = 0; l < links.length; l++) {
        const [a, b] = links[l];
        const dx = x[b] + vx[b] - x[a] - vx[a] || 1e-3;
        const dy = y[b] + vy[b] - y[a] - vy[a] || 1e-3;
        const d = Math.sqrt(dx * dx + dy * dy);
        // the asset of fewer relations moves more, so a hub stays
        const f = (((d - length) / d) * heat) / Math.min(degree[a], degree[b]);
        const share = degree[a] / (degree[a] + degree[b]);
        vx[b] -= dx * f * share;
        vy[b] -= dy * f * share;
        vx[a] += dx * f * (1 - share);
        vy[a] += dy * f * (1 - share);
      }
      build();
      for (let i = 0; i < n; i++) pushed(i, heat);
      const cx = midX[0];
      const cy = midY[0];
      for (let i = 0; i < n; i++) {
        vx[i] = (vx[i] - (x[i] - cx) * HOLD * heat) * DRAG;
        vy[i] = (vy[i] - (y[i] - cy) * HOLD * heat) * DRAG;
        x[i] += vx[i];
        y[i] += vy[i];
      }
    }
    return nodes.map((p, i) => ({ x: x[i], y: y[i] }));
  }

  window.AmassForce = { positions };
})();
