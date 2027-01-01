// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// The Graph page: the explorer, in a frame that is made the first time it is
// shown and then stays, out of sight while another page is. Coming back finds
// the drawing as it was left. A link to an asset goes to it in that drawing,
// with the View options as they are.
(function () {
  'use strict';

  const { base, h } = window.AmassApp;
  const KEPT = 'amass-graph:' + base;

  let frame = null;
  let shown = false;

  // graph shows the explorer at an address (#focus=…), or as it was left for
  // #/graph, and puts it out of sight for none.
  window.AmassApp.graph = function (address) {
    shown = address !== '';
    const inside = frame && frame.contentWindow.AmassGraph;
    if (frame) frame.classList.toggle('away', !shown);
    if (!shown) {
      if (inside) inside.away();
      return;
    }
    const asked = address === '#/graph' ? '' : address;
    if (!inside) {
      // not there yet, or still loading for an earlier address
      let kept = '';
      try {
        kept = sessionStorage.getItem(KEPT) || '';
      } catch { /* the browser keeps nothing here */ }
      if (frame && !asked) return;
      if (frame) frame.remove();
      frame = h('iframe', { id: 'graphFrame', title: 'Graph', src: base + '/graph' + (asked || kept) });
      frame.addEventListener('load', () => { if (shown) frame.focus(); });
      document.body.append(frame);
      return;
    }
    inside.show(asked);
    window.AmassApp.graphMoved(frame.contentWindow.location.hash);
    frame.focus();
  };

  // graphMoved is told the explorer's address when it changes: the page's own
  // address says it too, and a reload of any page returns to it
  window.AmassApp.graphMoved = function (address) {
    try {
      sessionStorage.setItem(KEPT, address);
    } catch { /* the browser keeps nothing here */ }
    if (shown) history.replaceState(null, '', address);
  };
})();
