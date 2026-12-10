// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// The Amass explorer shows a window of the graph and moves it as the user
// travels: it starts at one asset, brings in neighbours a page at a time,
// and lets the oldest assets leave once the drawing limit is reached.
// Everything it shows is collected data: it is only ever written as text,
// never as markup.
(function () {
  'use strict';

  const base = location.pathname.replace(/\/+$/, '');
  const PAGE = 100;
  const OWNER_BATCH = 200;
  const OWNER_COLORS = ['#e6194b', '#3cb44b', '#4363d8', '#f58231', '#911eb4', '#46a0a0', '#f032e6',
    '#9a6324', '#800000', '#808000', '#000075', '#bcbd22', '#17becf', '#ff7f0e'];
  const NO_OWNER = '#c8c8c8';
  // the correlation's rings, innermost first, and their colours
  const RINGS = [['in_scope', 'In scope', '#2e7d32'], ['admitted', 'Admitted by scope expansion', '#1565c0'],
    ['candidate', 'Left for review', '#f9a825'], ['rejected', 'Rejected or retracted', '#c62828']];
  const VIRTUAL = 'domain:';
  const INFRA = 'infra:';
  const LAYER_NAMES = { domain: 'subject', name: 'name', alias: 'alias', address: 'address', network: 'network',
    autonomous_system: 'autonomous system', provider: 'hosting party' };

  const state = {
    focus: '', trail: [], pinned: new Set(), hiddenTypes: new Set(), hiddenLabels: new Set(),
    trailLabels: new Map(), layout: 'force', dims: 2, theme: 'auto', panel: true, details: true,
    limit: 1500, ownerColor: true, fill: '', overlays: new Set(),
    layers: [], partyColor: true, partyColors: new Map(),
    touched: new Map(), tick: 0,
    expansions: new Map(), // id -> {key -> {next, total}}
    ownership: new Map(), ownerColors: new Map(),
    typeColors: new Map(), summary: null, selected: '',
  };

  const $ = (id) => document.getElementById(id);
  const el = (tag, text, cls) => {
    const e = document.createElement(tag);
    if (text !== undefined && text !== null) e.textContent = String(text);
    if (cls) e.className = cls;
    return e;
  };

  async function api(request, params) {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(params || {})) {
      if (v === undefined || v === null || v === '' || (Array.isArray(v) && v.length === 0)) continue;
      q.set(k, Array.isArray(v) ? v.join(',') : String(v));
    }
    const resp = await fetch(base + '/api/' + request + (q.toString() ? '?' + q : ''), { credentials: 'same-origin' });
    const body = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(body.error || resp.statusText);
    return body;
  }

  function showError(err) {
    const d = $('details');
    d.replaceChildren(el('p', String(err && err.message || err), 'error'));
  }

  // ---- the drawing ----

  // THEMES are the drawing's colours in each colour scheme.
  const THEMES = {
    light: { bg: '#fafafa', text: '#2b2d33', muted: '#6b7280', faint: '#9ca3af', edge: '#a9b0bc', link3d: '#9aa3b2',
      accent: '#2563eb', derived: '#60a5fa' },
    dark: { bg: '#15171c', text: '#e5e7eb', muted: '#9ca3af', faint: '#6b7280', edge: '#4b5563', link3d: '#64748b',
      accent: '#60a5fa', derived: '#3b82f6' },
  };

  // TYPE_LOOK gives each asset type a colour and a shape, so a kind of asset
  // is told apart at a glance: organizations and people stand out, the DNS
  // and the network each have their own family of colours.
  const TYPE_LOOK = {
    Organization: ['#f59e0b', 'hexagon'], Person: ['#ec4899', 'ellipse'], ContactRecord: ['#fb7185', 'round-tag'],
    Phone: ['#f472b6', 'round-tag'], StreetAddress: ['#fda4af', 'round-tag'], Account: ['#e879f9', 'round-diamond'],
    FQDN: ['#22c55e', 'ellipse'], DomainRecord: ['#86efac', 'round-rectangle'], URL: ['#2dd4bf', 'ellipse'],
    File: ['#5eead4', 'round-rectangle'], TLSCertificate: ['#a3e635', 'tag'],
    IPAddress: ['#38bdf8', 'diamond'], Netblock: ['#3b82f6', 'round-rectangle'], IPNetRecord: ['#93c5fd', 'round-rectangle'],
    AutonomousSystem: ['#6366f1', 'octagon'], AutnumRecord: ['#a5b4fc', 'octagon'], Service: ['#a78bfa', 'round-triangle'],
    Product: ['#c084fc', 'round-pentagon'], ProductRelease: ['#d8b4fe', 'round-pentagon'],
    Identifier: ['#94a3b8', 'round-diamond'], FundsTransfer: ['#eab308', 'barrel'], GeoLocation: ['#14b8a6', 'star'],
    StorageBucket: ['#f97316', 'barrel'],
  };

  function typeShape(type) { return (TYPE_LOOK[type] || [])[1] || 'ellipse'; }

  function styles(t) {
    return [
      { selector: 'node', style: {
        'shape': 'data(shape)', 'background-color': 'data(color)', 'background-opacity': 0.95,
        'width': 'data(size)', 'height': 'data(size)',
        'border-width': 2.5, 'border-color': 'data(owner)', 'border-opacity': 0.9,
        'label': 'data(display)', 'font-size': 10, 'font-weight': 500, 'min-zoomed-font-size': 8,
        'text-valign': 'bottom', 'text-margin-y': 4, 'color': t.text,
        'text-background-color': t.bg, 'text-background-opacity': 0.72, 'text-background-padding': 2,
        'text-background-shape': 'round-rectangle', 'text-max-width': 180, 'text-wrap': 'ellipsis',
        'transition-property': 'opacity, background-color, border-color, width, height',
        'transition-duration': 180 } },
      { selector: 'node.standin', style: { 'border-style': 'dashed' } },
      { selector: 'node.nooutline', style: { 'border-color': t.faint, 'border-width': 1, 'border-opacity': 0.5 } },
      { selector: 'node.focus', style: { 'font-size': 12, 'font-weight': 700, 'min-zoomed-font-size': 0,
        'underlay-color': t.accent, 'underlay-opacity': 0.28, 'underlay-padding': 10, 'underlay-shape': 'ellipse',
        'z-index': 20 } },
      { selector: 'node.pinned', style: { 'border-style': 'double', 'border-width': 6 } },
      { selector: 'node:selected', style: { 'overlay-color': t.accent, 'overlay-opacity': 0.22, 'overlay-padding': 7,
        'min-zoomed-font-size': 0, 'z-index': 30 } },
      { selector: 'edge', style: {
        'width': 1, 'line-color': t.edge, 'line-opacity': 0.55, 'target-arrow-color': t.edge,
        'target-arrow-shape': 'triangle', 'arrow-scale': 0.55, 'curve-style': 'bezier',
        'label': 'data(label)', 'font-size': 8, 'min-zoomed-font-size': 11, 'color': t.muted,
        'text-rotation': 'autorotate', 'text-background-color': t.bg, 'text-background-opacity': 0.7,
        'text-background-padding': 1, 'transition-property': 'opacity, line-color, width', 'transition-duration': 180 } },
      { selector: 'edge.signal', style: { 'line-style': 'dashed', 'line-dash-pattern': [6, 3], 'line-color': '#a855f7',
        'target-arrow-color': '#a855f7', 'color': '#a855f7', 'width': 1.6, 'line-opacity': 0.85 } },
      { selector: 'node.virtual', style: { 'background-opacity': 0.55, 'border-style': 'dotted', 'border-color': t.faint,
        'border-width': 1.5 } },
      { selector: 'node.byparty', style: { 'background-color': 'data(partyColor)' } },
      { selector: 'edge.derived', style: { 'line-color': t.derived, 'target-arrow-color': t.derived, 'line-opacity': 0.8 } },
    ].concat(RINGS.map(([ring, , color]) => ({ selector: 'node.ring-' + ring, style: {
      'underlay-color': color, 'underlay-opacity': 0.4, 'underlay-padding': 9, 'underlay-shape': 'ellipse' } })))
      .concat([
        // hovering an asset lights it and its neighbours, and fades the rest
        { selector: '.faded', style: { 'opacity': 0.12, 'text-opacity': 0 } },
        { selector: 'node.lit', style: { 'min-zoomed-font-size': 0, 'z-index': 25 } },
        { selector: 'edge.lit', style: { 'line-opacity': 1, 'width': 2, 'line-color': t.accent,
          'target-arrow-color': t.accent, 'min-zoomed-font-size': 0, 'z-index': 25 } },
        { selector: '.hidden', style: { 'display': 'none' } },
      ]);
  }


  const cy = cytoscape({
    container: $('graph'),
    minZoom: 0.05,
    maxZoom: 4,
    style: styles(THEMES.light),
  });

  function touch(id) { state.touched.set(id, ++state.tick); }

  function display(n) {
    let label = n.label || n.id;
    if (label.length > 40) label = label.slice(0, 39) + '…';
    return label;
  }

  function typeColor(type) {
    if (TYPE_LOOK[type]) return TYPE_LOOK[type][0];
    if (!state.typeColors.has(type)) {
      const n = state.typeColors.size;
      state.typeColors.set(type, 'hsl(' + ((n * 137.5) % 360) + ',65%,60%)');
    }
    return state.typeColors.get(type);
  }

  // sizeNodes makes an asset larger the more of the window it joins.
  function sizeNodes(nodes) {
    (nodes || cy.nodes()).forEach((n) => {
      const d = n.degree(false);
      n.data('size', Math.min(54, 16 + 4.5 * Math.sqrt(d)));
    });
  }

  // addNode draws an asset if it is not drawn, near the asset it came from.
  function addNode(n, near, index, count) {
    let node = cy.getElementById(n.id);
    if (node.nonempty()) return node;
    let pos = { x: 0, y: 0 };
    if (near && near.nonempty()) {
      const p = near.position();
      const r = 80 + 14 * Math.sqrt(count || 1);
      const a = (2 * Math.PI * (index || 0)) / (count || 1);
      pos = { x: p.x + r * Math.cos(a), y: p.y + r * Math.sin(a) };
    }
    node = cy.add({ group: 'nodes', data: { id: n.id, type: n.type, label: n.label, display: display(n),
      color: typeColor(n.type), shape: typeShape(n.type), size: 16, owner: NO_OWNER }, position: pos });
    applyOwner(node);
    applyFilter(node);
    touch(n.id);
    return node;
  }

  // edgeID keeps a relation's ID apart from the assets' IDs, which the
  // database numbers separately
  function edgeID(id) { return 'rel:' + id; }

  function addEdge(e) {
    if (cy.getElementById(edgeID(e.id)).nonempty()) return;
    if (cy.getElementById(e.from).empty() || cy.getElementById(e.to).empty()) return;
    const edge = cy.add({ group: 'edges', data: { id: edgeID(e.id), source: e.from, target: e.to, label: e.label } });
    applyFilter(edge);
  }

  function applyFilter(ele) {
    if (ele.isNode()) ele.toggleClass('hidden', state.hiddenTypes.has(ele.data('type')));
    else ele.toggleClass('hidden', state.hiddenLabels.has(ele.data('label')));
  }

  // makeRoom lets the assets touched longest ago leave until the drawing is
  // within its limit; the focus, the pinned and the selected stay.
  function makeRoom() {
    const nodes = cy.nodes();
    const over = nodes.length - state.limit;
    if (over <= 0) return;
    const keep = (id) => id === state.focus || id === state.selected || state.pinned.has(id);
    const old = nodes.filter((n) => !keep(n.id()))
      .sort((a, b) => (state.touched.get(a.id()) || 0) - (state.touched.get(b.id()) || 0))
      .slice(0, over);
    old.forEach((n) => { state.touched.delete(n.id()); state.expansions.delete(n.id()); });
    cy.remove(old);
  }

  function updateShown() {
    const s = state.summary;
    let text = 'Showing ' + cy.nodes().length.toLocaleString() + ' assets, ' + cy.edges().length.toLocaleString() + ' relations';
    if (s) text += ' of ' + (s.exact ? '' : 'at least ') + s.total_assets.toLocaleString() + ' assets' +
      (s.exact ? ', ' + s.total_relations.toLocaleString() + ' relations' : '');
    $('shown').textContent = text;
  }

  // ---- travelling ----

  function filterKey(f) { return JSON.stringify([f.direction || '', f.types || [], f.labels || []]); }

  // expand brings in the next page of an asset's neighbours, those the
  // filters show unless f names its own.
  async function expand(id, f) {
    f = f || {};
    // the filters' own choice sends nothing when nothing is hidden; a
    // filter given here is sent as it is
    const types = f.types !== undefined ? f.types : allOrList(
      visible(state.summary ? state.summary.assets.map((c) => c.type) : [], state.hiddenTypes), state.hiddenTypes);
    const labels = f.labels !== undefined ? f.labels : allOrList(
      visible(state.summary ? state.summary.relations.map((c) => c.label) : [], state.hiddenLabels), state.hiddenLabels);
    const key = filterKey({ direction: f.direction, types, labels });
    const done = state.expansions.get(id) || new Map();
    const at = done.get(key);
    if (at && at.next === 0) return at;
    const near = cy.getElementById(id);
    // a page whose assets are all drawn already brings nothing new: read on,
    // a few pages at most
    let offset = at ? at.next : 0;
    let page;
    for (let tries = 0; tries < 5; tries++) {
      page = await api('neighbors', { id, direction: f.direction, types, labels, offset, limit: PAGE });
      const fresh = page.nodes.filter((n) => cy.getElementById(n.id).empty()).length;
      page.nodes.forEach((n, i) => addNode(n, near, i, page.nodes.length));
      page.edges.forEach(addEdge);
      offset += page.nodes.length;
      if (fresh > 0 || !page.next) break;
    }
    const shown = offset;
    const result = { next: page.next || 0, total: page.total, shown };
    done.set(key, result);
    state.expansions.set(id, done);
    touch(id);
    near.data('display', display(near.data()) + (result.next ? '  +' + (result.total - shown) : ''));
    makeRoom();
    fetchOwners(page.nodes.map((n) => n.id));
    updateShown();
    return result;
  }

  function visible(all, hidden) { return all.filter((v) => !hidden.has(v)); }
  // allOrList sends no filter when nothing is hidden.
  function allOrList(list, hidden) { return hidden.size === 0 ? [] : list; }

  async function focus(id, opts) {
    opts = opts || {};
    let node = cy.getElementById(id);
    if (node.empty()) {
      const d = await api('asset', { id });
      node = addNode(d.asset);
      fetchOwners([id]);
    }
    cy.nodes().removeClass('focus');
    node.addClass('focus');
    state.focus = id;
    if (state.trail[state.trail.length - 1] !== id) state.trail.push(id);
    // the trail names an asset after it has left the window
    state.trailLabels.set(id, node.data('label') || id);
    if (state.trail.length > 30) state.trail.shift();
    renderTrail();
    renderFocus();
    if (!opts.noExpand) {
      state.fill = '';
      $('fillNote').textContent = '';
      $('partyBox').hidden = true;
      await expand(id);
    }
    if (!opts.noOverlay) await refreshOverlays();
    if (!opts.keepLayout) arrange();
    select(id);
    saveHash();
  }

  // ---- the page: colour scheme, panels, 2D or 3D ----

  const darkQuery = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

  function resolvedTheme() {
    if (state.theme === 'dark' || state.theme === 'light') return state.theme;
    return darkQuery && darkQuery.matches ? 'dark' : 'light';
  }

  function applyTheme() {
    const t = resolvedTheme();
    document.documentElement.dataset.theme = t;
    cy.style(styles(THEMES[t]));
    if (fg) fg.backgroundColor(THEMES[t].bg).linkColor((l) => (l.signal ? '#8e44ad' : THEMES[t].link3d));
    $('theme').value = state.theme;
  }

  function applyPanels() {
    $('panel').hidden = !state.panel;
    $('details').hidden = !state.details;
    $('togglePanel').setAttribute('aria-pressed', String(state.panel));
    $('toggleDetails').setAttribute('aria-pressed', String(state.details));
    cy.resize();
    fit3D();
  }

  function setDims(d) {
    state.dims = d;
    $('dims2').setAttribute('aria-pressed', String(d === 2));
    $('dims3').setAttribute('aria-pressed', String(d === 3));
    $('layout').disabled = d === 3;
    $('arrange').disabled = d === 3;
  }

  // ---- export ----

  // exportWindow has the server write what is shown (the assets and
  // relations the filters show) as a file for another tool.
  async function exportWindow() {
    const format = $('exportFormat').value;
    const nodes = cy.nodes().not('.hidden').map((n) => {
      const w = ownerOf(n.id());
      return { id: n.id(), type: n.data('type'), label: n.data('label'), ring: n.data('ring') || '',
        layer: n.data('layer') || '', party: n.data('party') || '', owner: w && !w.standIn ? (w.label || '') : '' };
    });
    const shown = new Set(nodes.map((n) => n.id));
    const edges = cy.edges().not('.hidden')
      .filter((e) => shown.has(e.data('source')) && shown.has(e.data('target')))
      .map((e) => ({ from: e.data('source'), to: e.data('target'), label: e.data('label'),
        kind: e.hasClass('signal') ? e.data('label') : '' }));
    const resp = await fetch(base + '/api/export', { method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ format, nodes, edges }) });
    if (!resp.ok) {
      const body = await resp.json().catch(() => ({}));
      throw new Error(body.error || resp.statusText);
    }
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'amass-explorer.' + format;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  // ---- 3D ----

  // The 3D view draws the same window as the 2D one, with 3d-force-graph,
  // loaded only when it is first chosen.
  let fg = null;
  let fgLoading = null;
  let fgTimer = 0;
  const fgNodes = new Map();

  function load3D() {
    if (window.ForceGraph3D) return Promise.resolve();
    if (!fgLoading) {
      fgLoading = new Promise((resolve, reject) => {
        const script = document.createElement('script');
        script.src = base + '/static/3d-force-graph.min.js';
        script.onload = resolve;
        script.onerror = () => reject(new Error('the 3D library could not be loaded'));
        document.head.append(script);
      });
    }
    return fgLoading;
  }

  async function show3D(on) {
    $('graph').hidden = on;
    $('graph3d').hidden = !on;
    if (!on) {
      if (fg) fg.pauseAnimation();
      cy.resize();
      return;
    }
    await load3D();
    const box = $('graph3d');
    if (!fg) {
      fg = window.ForceGraph3D()(box)
        .backgroundColor(THEMES[resolvedTheme()].bg)
        // the library may show a tooltip as markup: a label is given escaped
        .nodeLabel((n) => escapeHTML(n.label + ' (' + n.type + ')'))
        .nodeColor((n) => n.color)
        .nodeOpacity(0.95)
        .nodeRelSize(3.2)
        .linkOpacity(0.35)
        .linkWidth((l) => (l.signal ? 1.2 : 0.4))
        .linkDirectionalParticles((l) => (l.signal ? 2 : 0))
        .linkDirectionalParticleWidth(1.6)
        .linkDirectionalParticleColor(() => '#a855f7')
        .nodeVal((n) => (n.id === state.focus ? 14 : Math.max(1, (n.size - 14) / 4)))
        .linkLabel((l) => escapeHTML(l.label))
        .linkColor((l) => (l.signal ? '#8e44ad' : THEMES[resolvedTheme()].link3d))
        .linkDirectionalArrowLength(3)
        .linkDirectionalArrowRelPos(1)
        .onNodeClick((n) => select(n.id))
        .onNodeRightClick((n) => expand(n.id).catch(showError));
      window.addEventListener('resize', fit3D);
    }
    fg.width(box.clientWidth).height(box.clientHeight).resumeAnimation();
    sync3D();
  }

  // sync3D gives the 3D view what the 2D drawing shows, keeping the
  // positions of the assets it already placed.
  function sync3D() {
    if (!fg || state.dims !== 3) return;
    const nodes = [];
    const keep = new Set();
    cy.nodes().not('.hidden').forEach((n) => {
      const id = n.id();
      keep.add(id);
      let o = fgNodes.get(id);
      if (!o) {
        o = { id };
        fgNodes.set(id, o);
      }
      o.label = n.data('label');
      o.type = n.data('type');
      o.color = n.hasClass('byparty') ? n.data('partyColor') : n.data('color');
      o.size = n.data('size') || 16;
      nodes.push(o);
    });
    for (const id of [...fgNodes.keys()]) if (!keep.has(id)) fgNodes.delete(id);
    const links = cy.edges().not('.hidden')
      .filter((e) => keep.has(e.data('source')) && keep.has(e.data('target')))
      .map((e) => ({ source: e.data('source'), target: e.data('target'), label: e.data('label'),
        signal: e.hasClass('signal') }));
    fg.graphData({ nodes, links });
  }

  function schedule3D() {
    if (state.dims !== 3) return;
    clearTimeout(fgTimer);
    fgTimer = setTimeout(sync3D, 200);
  }

  function fit3D() {
    if (fg && state.dims === 3) fg.width($('graph3d').clientWidth).height($('graph3d').clientHeight);
  }

  function arrange() {
    if (state.dims === 3) {
      show3D(true).catch(showError);
      return;
    }
    if (!$('graph3d').hidden) show3D(false);
    const n = cy.getElementById(state.focus);
    let options;
    if (state.layout === 'hierarchy') {
      options = { name: 'breadthfirst', roots: n.nonempty() ? n : undefined, directed: false, spacingFactor: 1.2 };
    } else if (state.layout === 'layers') {
      options = layersLayout();
    } else if (state.layout === 'radial') {
      const dj = n.nonempty() ? cy.elements().dijkstra({ root: n, directed: false }) : null;
      options = { name: 'concentric', minNodeSpacing: 12, levelWidth: () => 1,
        concentric: (node) => {
          const ring = node.data('ring');
          if (ring) return 50 - RINGS.findIndex(([r]) => r === ring);
          if (!dj) return 0;
          const d = dj.distanceTo(node);
          return 100 - (isFinite(d) ? Math.min(d, 99) : 99);
        } };
    } else {
      options = { name: 'cose', randomize: false, nodeRepulsion: () => 9000, idealEdgeLength: () => 70,
        edgeElasticity: () => 80, gravity: 0.35, numIter: 1000, nodeOverlap: 8 };
    }
    // a window of moderate size settles in motion; a large one at once
    const animate = cy.nodes().length <= 700 && options.name !== 'preset';
    const layout = cy.layout(Object.assign({ fit: true, padding: 40, animate: animate ? (options.name === 'cose' ? 'end' : true) : false,
      animationDuration: 550, animationEasing: 'ease-out-cubic' }, options));
    // a few assets are not blown up to fill the window
    layout.one('layoutstop', () => {
      if (cy.zoom() > 1.2) {
        cy.zoom(1.2);
        cy.center();
      }
    });
    layout.run();
  }

  // ---- filling the window ----

  // footprint fills the window with what an asset controls, from the
  // controlled-assets lens, keeping the pinned assets; travelling goes on
  // from there.
  async function footprint(id) {
    const note = $('fillNote');
    const root = cy.getElementById(id);
    note.textContent = 'Finding what ' + (root.nonempty() ? root.data('label') : id) + ' controls…';
    let v;
    try {
      v = await api('footprint', { id, limit: state.limit });
    } catch (err) {
      note.textContent = '';
      throw err;
    }
    cy.remove(cy.nodes().filter((n) => !state.pinned.has(n.id()) && n.id() !== v.root.id));
    state.expansions.clear();
    const r = addNode(v.root);
    // what was brought in around it before is gone
    r.data('display', display(r.data()));
    v.nodes.forEach((n, i) => addNode(n, r, i, v.nodes.length));
    v.edges.forEach(addEdge);
    state.fill = 'footprint';
    $('partyBox').hidden = true;
    let text = 'What ' + v.root.label + ' controls: ' + v.nodes.length.toLocaleString() + ' of ' +
      v.total.toLocaleString() + ' assets shown';
    if (v.truncated && v.reason) text += ' (' + v.reason + ')';
    note.textContent = text;
    await focus(v.root.id, { keepLayout: true, noExpand: true });
    arrange();
    fetchOwners(v.nodes.map((n) => n.id));
    updateShown();
  }

  // infrastructure fills the window with where an asset's names are hosted,
  // from the network lens: each name, alias, address, network, autonomous
  // system and hosting party in its layer, coloured by the party hosting it.
  async function infrastructure(id) {
    const note = $('fillNote');
    const root = cy.getElementById(id);
    note.textContent = 'Finding where ' + (root.nonempty() ? root.data('label') : id) + '\'s names are hosted…';
    let v;
    try {
      v = await api('infrastructure', { id });
    } catch (err) {
      note.textContent = '';
      throw err;
    }
    cy.remove(cy.nodes().filter((n) => !state.pinned.has(n.id()) && n.id() !== v.root.id));
    state.expansions.clear();
    state.layers = v.layers || [];
    const r = addNode(v.root);
    // what was brought in around it before is gone
    r.data('display', display(r.data()));
    r.data('layer', 'domain');
    v.nodes.forEach((n, i) => {
      const node = addNode(n, r, i, v.nodes.length);
      node.data('layer', n.layer);
      if (n.party) node.data('party', n.party);
      if (!n.stored) node.addClass('virtual');
    });
    v.edges.forEach((e) => {
      const eid = 'inf:' + e.from + ':' + e.to + ':' + e.label;
      if (cy.getElementById(eid).empty() && cy.getElementById(e.from).nonempty() && cy.getElementById(e.to).nonempty()) {
        cy.add({ group: 'edges', classes: 'derived', data: { id: eid, source: e.from, target: e.to, label: e.label } });
      }
    });
    state.fill = 'infrastructure';
    let text = 'Where ' + v.root.label + '\'s names are hosted: ' + v.nodes.length.toLocaleString() + ' assets';
    if (v.truncated && v.reason) text += ' (' + v.reason + ')';
    note.textContent = text;
    renderParties(v.parties || {});
    applyParties();
    state.layout = 'layers';
    $('layout').value = 'layers';
    await focus(v.root.id, { keepLayout: true, noExpand: true });
    arrange();
    fetchOwners(v.nodes.filter((n) => n.stored).map((n) => n.id));
    updateShown();
  }

  function partyColor(party) {
    if (!state.partyColors.has(party)) {
      state.partyColors.set(party, party === 'own' ? '#2e7d32' : OWNER_COLORS[(state.partyColors.size + 3) % OWNER_COLORS.length]);
    }
    return state.partyColors.get(party);
  }

  function applyParties() {
    cy.nodes().forEach((n) => {
      const party = n.data('party');
      n.toggleClass('byparty', !!(state.partyColor && party));
      if (party) n.data('partyColor', partyColor(party));
    });
    schedule3D();
  }

  function renderParties(parties) {
    const list = $('parties');
    list.replaceChildren();
    Object.entries(parties).sort((a, b) => b[1] - a[1]).forEach(([party, n]) => {
      const li = el('li');
      const sw = el('span', null, 'swatch');
      sw.style.background = partyColor(party);
      li.append(sw, el('span', party === 'own' ? 'its own network' : party), el('span', n.toLocaleString(), 'count'));
      list.append(li);
    });
    $('partyBox').hidden = Object.keys(parties).length === 0;
  }

  // layersLayout places each asset in its layer's row, the subject on top.
  function layersLayout() {
    const order = state.layers.length ? state.layers : Object.keys(LAYER_NAMES);
    const rows = new Map();
    cy.nodes().forEach((n) => {
      let i = order.indexOf(n.data('layer'));
      if (i < 0) i = order.length;
      if (!rows.has(i)) rows.set(i, []);
      rows.get(i).push(n);
    });
    const positions = {};
    [...rows.entries()].forEach(([i, nodes]) => {
      nodes.sort((a, b) => String(a.data('party') || '').localeCompare(String(b.data('party') || '')) ||
        String(a.data('label')).localeCompare(String(b.data('label'))));
      const gap = 120;
      nodes.forEach((n, j) => { positions[n.id()] = { x: (j - (nodes.length - 1) / 2) * gap, y: i * 140 }; });
    });
    return { name: 'preset', positions: (n) => positions[n.id()] };
  }

  // ---- overlays ----

  // correlation overlays the domains of the asset's organization, each
  // haloed by its ring and tied to the organization by the signals that
  // found it; a domain the database does not hold is drawn faintly.
  async function correlation(id) {
    clearCorrelation();
    const note = $('corrNote');
    note.textContent = 'Finding the organization\'s domains…';
    let v;
    try {
      v = await api('correlation', { id });
    } catch (err) {
      note.textContent = String(err.message || err);
      return;
    }
    const org = addNode(v.org, cy.getElementById(id), 0, 1);
    v.domains.forEach((d, i) => {
      const nid = d.id || VIRTUAL + d.name;
      const node = addNode({ id: nid, type: 'FQDN', label: d.name }, org, i, v.domains.length);
      if (!d.id) node.addClass('virtual');
      node.addClass('ring-' + d.ring).addClass('correlated');
      node.data('ring', d.ring);
      const signals = d.signals && d.signals.length ? d.signals : ['own domain'];
      signals.forEach((s) => {
        const eid = 'sig:' + v.org.id + ':' + nid + ':' + s;
        if (cy.getElementById(eid).empty()) {
          cy.add({ group: 'edges', classes: 'signal', data: { id: eid, source: v.org.id, target: nid, label: s } });
        }
      });
    });
    makeRoom();
    fetchOwners(v.domains.filter((d) => d.id).map((d) => d.id));
    renderRings(v);
    note.textContent = v.org.label + ': ' + v.domains.length.toLocaleString() + ' domains' +
      (v.truncated ? ' (the first ones)' : '');
    updateShown();
  }

  function clearCorrelation() {
    cy.remove(cy.edges('.signal'));
    cy.remove(cy.nodes('.virtual').filter((n) => n.id() !== state.focus));
    RINGS.forEach(([ring]) => cy.nodes('.ring-' + ring).removeClass('ring-' + ring));
    cy.nodes('.correlated').removeData('ring').removeClass('correlated');
    $('rings').replaceChildren();
    $('corrNote').textContent = '';
    updateShown();
  }

  function renderRings(v) {
    const list = $('rings');
    list.replaceChildren();
    RINGS.forEach(([ring, label, color]) => {
      const n = (v.rings || {})[ring] || 0;
      const li = el('li', null, n ? '' : 'empty');
      const sw = el('span', null, 'swatch');
      sw.style.background = color;
      li.append(sw, el('span', label), el('span', n.toLocaleString(), 'count'));
      list.append(li);
    });
  }

  async function refreshOverlays() {
    if (state.overlays.has('correlation') && state.focus) await correlation(state.focus);
  }

  // ---- owners ----

  async function fetchOwners(ids) {
    const need = ids.filter((id) => !state.ownership.has(id));
    for (let i = 0; i < need.length; i += OWNER_BATCH) {
      let got;
      try {
        got = await api('owners', { ids: need.slice(i, i + OWNER_BATCH) });
      } catch (err) {
        return;
      }
      for (const [id, o] of Object.entries(got)) {
        state.ownership.set(id, o);
        const node = cy.getElementById(id);
        if (node.nonempty()) applyOwner(node);
      }
    }
    renderOwners();
  }

  function ownerOf(id) {
    const o = state.ownership.get(id);
    if (!o) return null;
    if (o.self) return { id, label: (cy.getElementById(id).data('label') || id), standIn: false };
    const real = (o.owners || []).filter((w) => !w.stand_in);
    if (real.length) return { id: real[0].org.id, label: orgLabel(real[0].org), org: real[0].org, standIn: false };
    if ((o.owners || []).length) return { id: '', standIn: true };
    return null;
  }

  function orgLabel(org) {
    const c = org.content || {};
    return c.name || c.legal_name || org.key || org.id;
  }

  function ownerColor(id) {
    if (!state.ownerColors.has(id)) {
      state.ownerColors.set(id, OWNER_COLORS[state.ownerColors.size % OWNER_COLORS.length]);
    }
    return state.ownerColors.get(id);
  }

  function applyOwner(node) {
    const w = ownerOf(node.id());
    node.toggleClass('nooutline', !state.ownerColor);
    node.toggleClass('standin', !!(w && w.standIn));
    node.data('owner', w && w.id ? ownerColor(w.id) : NO_OWNER);
  }

  function renderOwners() {
    const counts = new Map();
    let none = 0;
    let standIn = 0;
    const names = new Map();
    cy.nodes().forEach((n) => {
      const w = ownerOf(n.id());
      if (!w) none++;
      else if (w.standIn) standIn++;
      else {
        counts.set(w.id, (counts.get(w.id) || 0) + 1);
        names.set(w.id, w.label);
      }
    });
    const list = $('owners');
    list.replaceChildren();
    [...counts.entries()].sort((a, b) => b[1] - a[1]).forEach(([id, n]) => {
      const li = el('li');
      const ring = el('span', null, 'ring');
      ring.style.borderColor = ownerColor(id);
      const name = el('button', names.get(id) || id, 'link');
      name.title = 'Make this owner the focus';
      name.addEventListener('click', () => focus(id).catch(showError));
      li.append(ring, name, el('span', n, 'count'));
      list.append(li);
    });
    for (const [label, n, dashed] of [['Registered through a privacy service', standIn, true], ['No owner known', none, false]]) {
      if (!n) continue;
      const li = el('li');
      const ring = el('span', null, 'ring');
      ring.style.borderColor = dashed ? '#888' : NO_OWNER;
      if (dashed) ring.style.borderStyle = 'dashed';
      li.append(ring, el('span', label), el('span', n, 'count'));
      list.append(li);
    }
  }

  // ---- the panel ----

  function renderLegend(listId, items, hidden, color) {
    const list = $(listId);
    list.replaceChildren();
    items.forEach(({ name, count }) => {
      const li = el('li', null, count ? '' : 'empty');
      const box = el('input');
      box.type = 'checkbox';
      box.checked = !hidden.has(name);
      box.addEventListener('change', () => {
        if (box.checked) hidden.delete(name); else hidden.add(name);
        cy.elements().forEach(applyFilter);
        schedule3D();
        saveHash();
      });
      li.append(box);
      if (color) {
        const sw = el('span', null, 'swatch');
        sw.style.background = color(name);
        li.append(sw);
      }
      li.append(el('span', name), el('span', count.toLocaleString(), 'count'));
      list.append(li);
    });
  }

  function renderSummary() {
    const s = state.summary;
    s.assets.forEach((c) => typeColor(c.type));
    renderLegend('types', s.assets.map((c) => ({ name: c.type, count: c.count })), state.hiddenTypes, typeColor);
    renderLegend('labels', s.relations.map((c) => ({ name: c.label, count: c.count })), state.hiddenLabels);
    $('assetTotal').textContent = (s.exact ? '' : '≥ ') + s.total_assets.toLocaleString();
    $('relationTotal').textContent = s.exact ? s.total_relations.toLocaleString() : 'not counted';
    updateShown();
  }

  function renderTrail() {
    const ol = $('trail');
    ol.replaceChildren();
    state.trail.forEach((id) => {
      const b = el('button', state.trailLabels.get(id) || id, 'link');
      b.addEventListener('click', () => focus(id).catch(showError));
      const li = el('li');
      li.append(b);
      ol.append(li);
    });
  }

  function renderFocus() {
    const n = cy.getElementById(state.focus);
    const f = $('focus');
    f.replaceChildren();
    if (n.empty()) return;
    f.append(el('div', n.data('label')), el('div', n.data('type'), 'muted'));
  }

  function renderPins() {
    const ul = $('pins');
    ul.replaceChildren();
    state.pinned.forEach((id) => {
      const n = cy.getElementById(id);
      const b = el('button', n.nonempty() ? n.data('label') : id, 'link');
      b.addEventListener('click', () => { cy.getElementById(id).select(); select(id); });
      const li = el('li');
      li.append(b);
      ul.append(li);
    });
  }

  // ---- details ----

  async function select(id) {
    state.selected = id;
    touch(id);
    if (id.startsWith(INFRA)) {
      const n = cy.getElementById(id);
      const box = $('details');
      box.replaceChildren(el('h2', n.nonempty() ? n.data('label') : id), el('div', n.data('type') || '', 'muted'),
        el('p', 'The network lens names this ' + (LAYER_NAMES[n.data('layer')] || 'asset') +
          ', and the database holds no asset for it.', 'hint'));
      if (n.data('party')) box.append(el('p', 'Hosted by: ' + (n.data('party') === 'own' ? 'its own network' : n.data('party'))));
      return;
    }
    if (id.startsWith(VIRTUAL)) {
      const box = $('details');
      box.replaceChildren(el('h2', id.slice(VIRTUAL.length)), el('div', 'FQDN', 'muted'),
        el('p', 'The related-domains lens names this domain, and the database does not hold it yet.', 'hint'));
      const n = cy.getElementById(id);
      if (n.nonempty() && n.data('ring')) box.append(el('p', 'Ring: ' + n.data('ring').replace('_', ' ')));
      return;
    }
    let d;
    try {
      d = await api('asset', { id });
    } catch (err) {
      showError(err);
      return;
    }
    if (state.selected !== id) return;
    state.ownership.set(id, d.ownership || {});
    const node = cy.getElementById(id);
    if (node.nonempty()) applyOwner(node);
    renderDetails(d);
  }

  function renderDetails(d) {
    const box = $('details');
    box.replaceChildren();
    const a = d.asset;
    box.append(el('h2', a.label), el('div', a.type + ' · ' + a.id, 'muted'));
    const drawn = cy.getElementById(a.id);
    if (drawn.nonempty() && drawn.data('party')) {
      box.append(el('div', (LAYER_NAMES[drawn.data('layer')] || '') + ' · hosted by ' +
        (drawn.data('party') === 'own' ? 'its own network' : drawn.data('party')), 'muted'));
    }

    const actions = el('div', null, 'actions');
    const button = (text, fn) => {
      const b = el('button', text);
      b.type = 'button';
      b.addEventListener('click', () => Promise.resolve(fn()).catch(showError));
      actions.append(b);
    };
    button('Make focus', () => focus(a.id));
    button('Bring in neighbours', () => expand(a.id));
    button('What it controls', () => footprint(a.id));
    button('Where its names are hosted', () => infrastructure(a.id));
    button(state.pinned.has(a.id) ? 'Unpin' : 'Pin', () => {
      if (state.pinned.has(a.id)) state.pinned.delete(a.id); else state.pinned.add(a.id);
      cy.getElementById(a.id).toggleClass('pinned', state.pinned.has(a.id));
      renderPins();
      renderDetails(d);
    });
    button('Remove from view', () => {
      if (a.id === state.focus) return;
      state.pinned.delete(a.id);
      cy.remove(cy.getElementById(a.id));
      renderPins();
      updateShown();
      renderOwners();
    });
    box.append(actions);

    box.append(ownerBlock(a, d.ownership || {}));

    if (d.relations && d.relations.length) {
      box.append(el('h3', 'Relations' + (d.capped ? ' (the first ' + d.relations.reduce((n, r) => n + r.count, 0).toLocaleString() + ' read)' : '')));
      const t = el('table');
      d.relations.forEach((r) => {
        const tr = el('tr');
        tr.append(el('td', (r.direction === 'out' ? '→ ' : '← ') + r.label));
        const td = el('td');
        const show = el('button', 'Show ' + r.count.toLocaleString(), 'link');
        show.addEventListener('click', () => expand(a.id, { direction: r.direction, labels: [r.label], types: [] }).catch(showError));
        td.append(show);
        tr.append(td);
        t.append(tr);
      });
      box.append(t);
    }

    box.append(el('h3', 'Properties'));
    const props = el('table');
    flatten(d.properties, '').forEach(([k, v]) => {
      const tr = el('tr');
      tr.append(el('td', k), el('td', v));
      props.append(tr);
    });
    const seen = [['first stored', d.created_at], ['last seen', d.last_seen]];
    seen.forEach(([k, v]) => {
      if (!v) return;
      const tr = el('tr');
      tr.append(el('td', k), el('td', new Date(v).toLocaleString()));
      props.append(tr);
    });
    box.append(props);

    if (d.sources && d.sources.length) {
      box.append(el('h3', 'Recorded by'), el('div', d.sources.join(', ')));
    }
    if (d.evidence && d.evidence.length) {
      const det = el('details');
      det.append(el('summary', 'Evidence (' + d.evidence.length + ')'));
      const t = el('table');
      d.evidence.forEach((ev) => {
        const tr = el('tr');
        tr.append(el('td', ev.source || ev.kind), el('td', ev.property ? short(JSON.stringify(ev.property)) : ev.kind));
        t.append(tr);
      });
      det.append(t);
      box.append(det);
    }
  }

  function ownerBlock(a, o) {
    const div = el('div', null, 'owner');
    if (o.self) {
      div.append(el('div', 'An organization: its own owner.'));
      return div;
    }
    const owners = o.owners || [];
    if (!owners.length) {
      div.append(el('div', o.undetermined ? 'No owner was found within the search limits.' : 'No owner is recorded.'));
      return div;
    }
    owners.forEach((w) => {
      const line = el('div');
      if (w.stand_in) {
        line.append(el('span', 'Registered through '), el('strong', orgLabel(w.org)),
          el('span', ', a privacy service: the real owner is not stated.'));
      } else {
        const ring = el('span', null, 'ring');
        ring.style.borderColor = ownerColor(w.org.id);
        ring.style.display = 'inline-block';
        ring.style.verticalAlign = 'middle';
        const name = el('button', orgLabel(w.org), 'link');
        name.addEventListener('click', () => focus(w.org.id).catch(showError));
        line.append(ring, el('span', ' Owned by '), name);
      }
      div.append(line);
      const path = (w.path || []).map((p) => p.from + ' —' + p.label + '→ ' + p.to).join('  ·  ');
      if (path) div.append(el('div', 'because ' + path, 'path'));
    });
    return div;
  }

  function escapeHTML(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
  }

  function short(s) { return s.length > 500 ? s.slice(0, 499) + '…' : s; }

  function flatten(v, prefix) {
    if (v === null || v === undefined) return [];
    if (typeof v !== 'object') return [[prefix || 'value', short(String(v))]];
    if (Array.isArray(v)) return [[prefix || 'value', short(JSON.stringify(v))]];
    let out = [];
    for (const [k, val] of Object.entries(v)) {
      const key = prefix ? prefix + '.' + k : k;
      if (val && typeof val === 'object' && !Array.isArray(val)) out = out.concat(flatten(val, key));
      else out.push([key, short(typeof val === 'string' ? val : JSON.stringify(val))]);
    }
    return out;
  }

  // ---- search ----

  let searchTimer = 0;
  let searchSeq = 0;
  $('search').addEventListener('input', () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(runSearch, 300);
  });
  $('search').addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') {
      const first = $('results').querySelector('li');
      if (first) first.click();
    } else if (ev.key === 'Escape') {
      $('results').hidden = true;
    }
  });

  async function runSearch() {
    const text = $('search').value.trim();
    const list = $('results');
    if (text.length < 2) { list.hidden = true; return; }
    const seq = ++searchSeq;
    let hits;
    try {
      hits = await api('search', { q: text, types: allOrList(visible(state.summary.assets.map((c) => c.type), state.hiddenTypes), state.hiddenTypes) });
    } catch (err) {
      list.replaceChildren(el('li', err.message, 'error'));
      list.hidden = false;
      return;
    }
    if (seq !== searchSeq) return;
    list.replaceChildren();
    if (!hits.length) list.append(el('li', 'Nothing matches.', 'muted'));
    hits.forEach((h) => {
      const li = el('li');
      li.append(el('span', h.label), el('span', '  ' + h.type + ' · ' + h.field, 'type'));
      li.addEventListener('click', () => {
        list.hidden = true;
        focus(h.id).catch(showError);
      });
      list.append(li);
    });
    list.hidden = false;
  }

  // ---- the address keeps the view ----

  function saveHash() {
    const p = new URLSearchParams();
    if (state.focus) p.set('focus', state.focus);
    p.set('layout', state.layout);
    if (state.dims === 3) p.set('dims', '3');
    if (state.theme !== 'auto') p.set('theme', state.theme);
    if (!state.panel) p.set('panel', 'off');
    if (!state.details) p.set('details', 'off');
    p.set('limit', String(state.limit));
    if (state.hiddenTypes.size) p.set('hide', [...state.hiddenTypes].join(','));
    if (state.hiddenLabels.size) p.set('hideRel', [...state.hiddenLabels].join(','));
    if (!state.ownerColor) p.set('owners', 'off');
    if (state.fill) p.set('fill', state.fill);
    if (!state.partyColor) p.set('parties', 'off');
    if (state.overlays.size) p.set('ov', [...state.overlays].join(','));
    history.replaceState(null, '', '#' + p.toString());
  }

  function loadHash() {
    const p = new URLSearchParams(location.hash.slice(1));
    const split = (s) => (s ? s.split(',').filter(Boolean) : []);
    // a 3D layout in an older address is the 3D switch now
    setDims(p.get('dims') === '3' || p.get('layout') === '3d' ? 3 : 2);
    state.layout = ['force', 'hierarchy', 'radial', 'layers'].includes(p.get('layout')) ? p.get('layout') : 'force';
    let saved = '';
    try {
      saved = localStorage.getItem('amass-explorer-theme') || '';
    } catch (err) {
      saved = '';
    }
    state.theme = ['auto', 'light', 'dark'].includes(p.get('theme')) ? p.get('theme') :
      (['light', 'dark'].includes(saved) ? saved : 'auto');
    state.panel = p.get('panel') !== 'off';
    state.details = p.get('details') !== 'off';
    const limit = parseInt(p.get('limit'), 10);
    if (limit >= 100 && limit <= 10000) state.limit = limit;
    split(p.get('hide')).forEach((t) => state.hiddenTypes.add(t));
    split(p.get('hideRel')).forEach((l) => state.hiddenLabels.add(l));
    state.ownerColor = p.get('owners') !== 'off';
    state.fill = ['footprint', 'infrastructure'].includes(p.get('fill')) ? p.get('fill') : '';
    state.partyColor = p.get('parties') !== 'off';
    $('partyColor').checked = state.partyColor;
    split(p.get('ov')).filter((o) => o === 'correlation').forEach((o) => state.overlays.add(o));
    $('ovCorrelation').checked = state.overlays.has('correlation');
    $('layout').value = state.layout;
    $('limit').value = state.limit;
    $('ownerColor').checked = state.ownerColor;
    return p.get('focus') || '';
  }

  // ---- wiring ----

  cy.on('tap', 'node', (ev) => select(ev.target.id()));
  cy.on('add remove', schedule3D);
  let sizeTimer = 0;
  cy.on('add remove', 'edge', () => {
    clearTimeout(sizeTimer);
    sizeTimer = setTimeout(() => sizeNodes(), 60);
  });
  // hovering an asset lights it and what it joins, and fades the rest
  cy.on('mouseover', 'node', (ev) => {
    if (cy.nodes().length < 2) return;
    cy.elements().addClass('faded');
    ev.target.closedNeighborhood().removeClass('faded').addClass('lit');
  });
  cy.on('mouseout', 'node', () => cy.elements().removeClass('faded lit'));
  cy.on('dbltap', 'node', (ev) => expand(ev.target.id()).catch(showError));
  $('layout').addEventListener('change', () => { state.layout = $('layout').value; arrange(); saveHash(); });
  $('dims2').addEventListener('click', () => { setDims(2); arrange(); saveHash(); });
  $('dims3').addEventListener('click', () => { setDims(3); arrange(); saveHash(); });
  $('theme').addEventListener('change', () => {
    state.theme = $('theme').value;
    try {
      localStorage.setItem('amass-explorer-theme', state.theme);
    } catch (err) {
      // a browser that keeps nothing still shows the chosen scheme
    }
    applyTheme();
    saveHash();
  });
  if (darkQuery && darkQuery.addEventListener) {
    darkQuery.addEventListener('change', () => { if (state.theme === 'auto') applyTheme(); });
  }
  $('togglePanel').addEventListener('click', () => { state.panel = !state.panel; applyPanels(); saveHash(); });
  $('toggleDetails').addEventListener('click', () => { state.details = !state.details; applyPanels(); saveHash(); });
  $('arrange').addEventListener('click', arrange);
  $('ovCorrelation').addEventListener('change', () => {
    if ($('ovCorrelation').checked) {
      state.overlays.add('correlation');
      correlation(state.focus).then(arrange).catch(showError);
    } else {
      state.overlays.delete('correlation');
      clearCorrelation();
    }
    saveHash();
  });
  $('export').addEventListener('click', () => exportWindow().catch(showError));
  $('infrastructure').addEventListener('click', () => {
    if (state.focus) infrastructure(state.focus).catch(showError);
  });
  $('partyColor').addEventListener('change', () => {
    state.partyColor = $('partyColor').checked;
    applyParties();
    saveHash();
  });
  $('footprint').addEventListener('click', () => {
    if (state.focus) footprint(state.focus).catch(showError);
  });
  $('limit').addEventListener('change', () => {
    const v = parseInt($('limit').value, 10);
    if (v >= 100 && v <= 10000) { state.limit = v; makeRoom(); updateShown(); renderOwners(); saveHash(); }
  });
  $('ownerColor').addEventListener('change', () => {
    state.ownerColor = $('ownerColor').checked;
    cy.nodes().forEach(applyOwner);
    saveHash();
  });
  document.querySelectorAll('[data-all],[data-none]').forEach((b) => {
    b.addEventListener('click', () => {
      const which = b.dataset.all || b.dataset.none;
      const hidden = which === 'types' ? state.hiddenTypes : state.hiddenLabels;
      hidden.clear();
      if (b.dataset.none) {
        (which === 'types' ? state.summary.assets.map((c) => c.type) : state.summary.relations.map((c) => c.label))
          .forEach((v) => hidden.add(v));
      }
      renderSummary();
      cy.elements().forEach(applyFilter);
      saveHash();
    });
  });

  async function start() {
    const wanted = loadHash();
    applyTheme();
    applyPanels();
    try {
      state.summary = await api('summary');
      renderSummary();
      const first = wanted || (await api('start')).id;
      if (state.fill === 'footprint') await footprint(first);
      else if (state.fill === 'infrastructure') await infrastructure(first);
      else await focus(first);
    } catch (err) {
      showError(err);
    }
  }
  start();
})();
