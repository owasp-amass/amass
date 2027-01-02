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

  const base = document.body.dataset.base;
  const PAGE = 100;
  const OWNER_BATCH = 200;
  const OWNER_COLORS = ['#e6194b', '#3cb44b', '#4363d8', '#f58231', '#911eb4', '#46a0a0', '#f032e6',
    '#9a6324', '#800000', '#808000', '#000075', '#bcbd22', '#17becf', '#ff7f0e'];
  const NO_OWNER = '#c8c8c8';
  // the correlation's rings, innermost first, and their colours
  const RINGS = [['in_scope', 'In scope', '#2e7d32'], ['admitted', 'Admitted by scope expansion', '#1565c0'],
    ['candidate', 'Left for review', '#f9a825'], ['rejected', 'Rejected or retracted', '#c62828']];
  // DECISIONS are what the ownership and network lenses decide of a
  // finding, with their colours; a related domain's decision is its ring
  const DECISIONS = {
    ownership: [['propose', 'Proposed: enough to record who it belongs to', '#2e7d32'],
      ['review', 'Needs review by a person', '#f9a825'], ['weak', 'Weak: reported only', '#90a4ae']],
    domains: RINGS,
    networks: [['expand', 'A strong signal: add to scope', '#2e7d32'], ['review', 'Needs review by a person', '#f9a825']],
  };
  // SIGNAL_BOX is each family's switch in the panel
  const SIGNAL_BOX = { ownership: 'sigOwnership', domains: 'ovCorrelation', networks: 'sigNetworks' };
  const FAMILIES = [['ownership', 'Assets not yet attributed'], ['domains', 'Related domains'],
    ['networks', 'Related networks']];
  const VIRTUAL = 'domain:';
  const INFRA = 'infra:';
  // a group stands for an asset's neighbours of one type not drawn yet
  const GROUP = 'group:';
  // an asset with more neighbours than GROUP_AT has them summarised by type;
  // a type with SMALL_TYPE or fewer is drawn, and a group opens GROUP_PAGE at
  // a time
  const GROUP_AT = 40;
  const SMALL_TYPE = 8;
  const GROUP_PAGE = 50;
  // looking inside a group shows INSIDE_PAGE of its assets at a time
  const INSIDE_PAGE = 100;
  // past FAST_EDGES relations, they are drawn as plain lines
  const FAST_EDGES = 1200;
  // past FORCE_AT assets, the force arrangement is explorerforce.js's, which
  // takes a second where Cytoscape's would hold the page for many
  const FORCE_AT = 250;
  const LAYER_NAMES = { domain: 'subject', name: 'name', alias: 'alias', address: 'address', network: 'network',
    autonomous_system: 'autonomous system', provider: 'hosting party' };
  // TYPE_LAYERS is the layer of an asset the hosting view did not bring in
  // itself, and HOLDS the layers that hold others, which stay the longest
  const TYPE_LAYERS = { FQDN: 'name', IPAddress: 'address', Netblock: 'network', AutonomousSystem: 'autonomous_system' };
  const HOLDS = ['network', 'autonomous_system', 'provider'];

  const state = {
    spot: null, // the spotlight on: { key, label, collect }
    diffs: null, // the differences file opened, read in the page only
    diffRings: true, // ring the drawn assets the file names
    focus: '', trail: [], pinned: new Set(), hiddenTypes: new Set(), hiddenLabels: new Set(),
    trailLabels: new Map(), layout: 'force', dims: 2, turn: false, theme: 'auto', panel: true, details: true,
    limit: 2000, ownerColor: true, fill: '', overlays: new Set(),
    layers: [], partyColor: false, partyColors: new Map(),
    touched: new Map(), tick: 0,
    expansions: new Map(), // id -> {key -> {next, total}}
    ownership: new Map(), ownerColors: new Map(),
    typeColors: new Map(), palette: {}, summary: null, selected: '', chart: '',
    // popLabels names what is around the selection whatever the zoom; without
    // it only what NAMED lists keeps its name
    popLabels: true,
    // findings are the signal findings drawn, by asset; signalEdges each
    // signal line's finding and signal; signalViews each family's answer
    findings: new Map(), signalEdges: new Map(), signalViews: {}, catalog: null, witness: true,
    // proposalEdges are the proposal lines drawn; proposalsView the answer
    proposalEdges: new Map(), proposalsView: null,
    // review is whether this link may decide proposals (and why not), ticked
    // the proposals ticked in the Review list, reviewKind its kind filter
    review: null, ticked: new Set(), reviewKind: '', reviewAt: '',
    // attack is the attack plan of the focus; attackPath the path drawn
    attack: null, attackPath: 0,
    // time marks what is new since newSince and fades what was not seen
    // since staleSince (days back, or a date); scopeDim dims what the
    // focus's organization does not own; minimap shows the overview map
    newSince: '', staleSince: '', scopeDim: false, minimap: true,
    // target is the asset the panel's + buttons bring neighbours in around;
    // targetCounts its neighbours by type
    target: '', targetCounts: null, fast: false,
    // inside is the group being looked inside, with the drawing set aside
    inside: null,
  };

  const $ = (id) => document.getElementById(id);
  const el = (tag, text, cls) => {
    const e = document.createElement(tag);
    if (text !== undefined && text !== null) e.textContent = String(text);
    if (cls) e.className = cls;
    return e;
  };

  // BUSY says what the explorer is waiting for, over the drawing
  const BUSY = { neighbors: 'Bringing in neighbours…', footprint: 'Finding what it controls…',
    infrastructure: 'Finding where its names are hosted…', address: 'Finding what is at the address…', correlation: 'Finding the organization\'s domains…',
    summary: 'Counting the database…', asset: 'Reading the asset…', chart: 'Drawing the chart…',
    attack_paths: 'Planning the attack paths…' };
  let busyCount = 0;

  function busy(text, on) {
    busyCount = Math.max(0, busyCount + (on ? 1 : -1));
    const b = $('busy');
    if (on) b.textContent = text;
    b.hidden = busyCount === 0;
  }

  async function api(request, params, quiet) {
    const msg = quiet ? '' : BUSY[request];
    if (msg) busy(msg, true);
    try {
      return await apiCall(request, params);
    } finally {
      if (msg) busy(msg, false);
    }
  }

  // apiPost posts JSON to the server, for what changes something.
  async function apiPost(request, body) {
    const resp = await fetch(base + '/api/' + request, { method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    const out = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(out.error || resp.statusText);
    return out;
  }

  async function apiCall(request, params) {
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

  // THEMES are the drawing's colours in each colour scheme. They match the
  // 3D looks (explorer3d.js): a name sits on a pill, as in 3D.
  const THEMES = {
    // studio light
    light: { bg: '#e3e7ec', text: '#1f2937', muted: '#5d6676', faint: '#98a0ae', edge: '#64748b', link3d: '#64748b',
      accent: '#2563eb', derived: '#60a5fa', rim: '#6b7280', pill: '#f1f3f6', pillBorder: '#c3cbe0', grid: '#d5dbe3' },
    // control room
    dark: { bg: '#0c1424', text: '#e6f1ff', muted: '#9fb0c8', faint: '#5f7090', edge: '#5b7fa8', link3d: '#5b7fa8',
      accent: '#38bdf8', derived: '#0ea5e9', rim: '#050a14', pill: '#081222', pillBorder: '#1e4a6b', grid: '#1c2c47' },
    graphite: { bg: '#16171a', text: '#f3f4f6', muted: '#a1a1aa', faint: '#6b7280', edge: '#7a808a', link3d: '#6b7280',
      accent: '#f5b84a', derived: '#d99a2b', rim: '#0b0c0e', pill: '#18191d', pillBorder: '#5c4a26', grid: '#2e3137' },
  };

  // TYPE_SHAPES gives the asset types their shapes; their colours come from
  // Amass, the same in every drawing.
  const TYPE_SHAPES = {
    Organization: 'hexagon', Person: 'ellipse', ContactRecord: 'round-tag', Phone: 'round-tag',
    StreetAddress: 'round-tag', Account: 'round-diamond', FQDN: 'ellipse', DomainRecord: 'round-rectangle',
    URL: 'ellipse', File: 'round-rectangle', TLSCertificate: 'tag', IPAddress: 'diamond',
    Netblock: 'round-rectangle', IPNetRecord: 'round-rectangle', AutonomousSystem: 'octagon',
    AutnumRecord: 'octagon', Service: 'round-triangle', Product: 'round-pentagon', ProductRelease: 'round-pentagon',
    Identifier: 'round-diamond', FundsTransfer: 'barrel', GeoLocation: 'star', CloudResource: 'barrel',
  };

  function typeShape(type) { return TYPE_SHAPES[type] || 'ellipse'; }

  // toHex turns any CSS colour (Amass names its colours) into #rrggbb.
  const probe = document.createElement('canvas').getContext('2d');
  function toHex(c) {
    probe.fillStyle = '#888888';
    probe.fillStyle = c;
    return probe.fillStyle;
  }

  // mix blends a colour towards another, for the shading.
  function mix(hex, to, f) {
    const p = (h) => [1, 3, 5].map((k) => parseInt(h.slice(k, k + 2), 16));
    if (!/^#[0-9a-f]{6}$/i.test(hex)) return hex;
    const a = p(hex);
    const b = p(to);
    return '#' + a.map((v, k) => Math.round(v + (b[k] - v) * f).toString(16).padStart(2, '0')).join('');
  }

  // shades are a type's colour lit from the middle: light, the colour, dark.
  function shades(color) { return [mix(color, '#ffffff', 0.55), color, mix(color, '#000000', 0.35)]; }

  // gloss is a type's colour as a glossy surface lit from the top left, as
  // the 3D view's shapes are: a picture the shape clips, made here.
  function gloss(color) {
    const [light, base, dark] = shades(color);
    const svg = '<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64">' +
      '<radialGradient id="b" cx="38%" cy="32%" r="78%"><stop offset="0" stop-color="' + light + '"/>' +
      '<stop offset=".5" stop-color="' + base + '"/><stop offset="1" stop-color="' + dark + '"/></radialGradient>' +
      '<radialGradient id="h" cx="34%" cy="24%" r="28%"><stop offset="0" stop-color="#fff" stop-opacity=".8"/>' +
      '<stop offset="1" stop-color="#fff" stop-opacity="0"/></radialGradient>' +
      '<rect width="64" height="64" fill="url(#b)"/><rect width="64" height="64" fill="url(#h)"/></svg>';
    return 'data:image/svg+xml;utf8,' + encodeURIComponent(svg);
  }

  // typeStyles gives each type's assets their colour, glossy and lit.
  function typeStyles() {
    return [...state.typeColors.entries()].map(([type, color]) => ({
      selector: 'node[type = "' + type.replace(/["\\]/g, '') + '"]',
      style: { 'background-color': color, 'background-image': gloss(color), 'background-width': '100%',
        'background-height': '100%', 'background-clip': 'node' } }));
  }

  // A relation's width is given on the screen: zoomed out, a line keeps its
  // width in pixels rather than thinning with the drawing, so it stays easy
  // to see and to click. ew(px) is a width for the style; edgeZoom is the
  // zoom the widths were last worked out for (see the zoom handler).
  let edgeZoom = 1;
  const ew = (px) => () => px / Math.min(1, edgeZoom);

  // DIFF_RINGS are the rings a reconcile file's differences are drawn with,
  // by kind, most pressing first: an address a cloud account no longer
  // holds that names still point at, an asset the inventory and Amass
  // disagree about, and one the inventory does not list.
  // NEW_RING is the colour of the ring around what is new
  const NEW_RING = '#06b6d4';

  const DIFF_RINGS = {
    dangling: { color: '#ef4444', label: 'names point at it, and the cloud account does not hold it' },
    disagree: { color: '#f97316', label: 'the inventory and Amass disagree' },
    unknown: { color: '#eab308', label: 'the inventory does not list it' },
  };

  // NAMED keeps its name when the names around the selection are off: the
  // focus, the selection, what is pointed at, how many a group holds, and
  // what the user asked to see drawn over the assets
  const NAMED = ['node.focus', 'node:selected', 'node.pointed', 'node.group', 'node.insideparent', 'node.spot', 'node.attackend',
    'edge:selected', 'edge.spot', 'edge.attack', 'edge.signal', 'edge.proposal'].join(', ');

  function styles(t) {
    return [
      { selector: 'node', style: {
        'shape': 'data(shape)', 'background-color': 'data(color)', 'background-opacity': 1,
        'width': 'data(size)', 'height': 'data(size)',
        'border-width': 2.5, 'border-color': 'data(owner)', 'border-opacity': 0.95,
        'label': 'data(display)', 'font-size': 10, 'font-weight': 500, 'min-zoomed-font-size': 8,
        'text-valign': 'bottom', 'text-margin-y': 6, 'color': t.text,
        'text-background-color': t.pill, 'text-background-opacity': 0.82, 'text-background-shape': 'round-rectangle',
        'text-background-padding': 3, 'text-border-color': t.pillBorder, 'text-border-width': 1,
        'text-border-opacity': 0.9, 'text-max-width': 180, 'text-wrap': 'ellipsis',
        'transition-property': 'opacity, border-color, width, height', 'transition-duration': 180 } },
    ].concat(typeStyles()).concat([
      { selector: 'node.standin', style: { 'border-style': 'dashed' } },
      { selector: 'node.nooutline', style: { 'border-color': t.rim, 'border-width': 1, 'border-opacity': 0.6 } },
      { selector: 'node.focus', style: { 'font-size': 12.5, 'font-weight': 600, 'min-zoomed-font-size': 0,
        'underlay-color': t.accent, 'underlay-opacity': 0.3, 'underlay-padding': 14, 'underlay-shape': 'ellipse',
        'outline-color': t.accent, 'outline-width': 2, 'outline-offset': 7, 'outline-opacity': 0.9,
        'text-border-color': t.accent, 'z-index': 20 } },
      { selector: 'node.pinned', style: { 'border-style': 'double', 'border-width': 6 } },
      { selector: 'node:selected', style: { 'underlay-color': t.accent, 'underlay-opacity': 0.45, 'underlay-padding': 7,
        'underlay-shape': 'ellipse', 'border-width': 3.5, 'outline-color': t.accent, 'outline-width': 1.5,
        'outline-offset': 5, 'outline-opacity': 0.9, 'text-border-color': t.accent, 'min-zoomed-font-size': 0,
        'z-index': 30 } },
      { selector: 'edge', style: {
        'width': ew(2.4), 'line-color': t.edge, 'line-opacity': 0.75, 'target-arrow-color': t.edge, 'line-cap': 'round',
        'target-arrow-shape': 'triangle', 'arrow-scale': 0.55, 'curve-style': 'bezier',
        'label': 'data(label)', 'font-size': 8, 'min-zoomed-font-size': 11, 'color': t.muted,
        'text-rotation': 'autorotate', 'text-background-color': t.pill, 'text-background-opacity': 0.75,
        'text-background-shape': 'round-rectangle', 'text-background-padding': 2,
        // width is left out: a zoom works the widths out again for every line
        'transition-property': 'opacity, line-color', 'transition-duration': 180 } },
      { selector: 'edge.signal', style: { 'line-style': 'dashed', 'line-dash-pattern': [6, 3], 'line-color': '#a855f7',
        'target-arrow-color': '#a855f7', 'color': '#a855f7', 'width': ew(2.6), 'line-opacity': 0.85 } },
      { selector: 'node.virtual', style: { 'background-opacity': 0.55, 'border-style': 'dotted', 'border-color': t.faint,
        'border-width': 1.5 } },
      { selector: 'node.byparty', style: { 'background-fill': 'solid', 'background-color': 'data(partyColor)',
        'background-image': 'none' } },
      // a line of a view's own, standing for several stored relations or none: dashed, so it is never
      // taken for one stored relation
      { selector: 'edge.derived', style: { 'line-color': t.derived, 'target-arrow-color': t.derived, 'line-opacity': 0.8,
        'line-style': 'dashed', 'line-dash-pattern': [6, 4] } },
      // a group: the neighbours of one type not drawn yet
      { selector: 'node.group', style: { 'background-fill': 'solid', 'background-image': 'none', 'background-opacity': 0.28,
        'border-color': 'data(color)', 'border-style': 'dashed', 'border-width': 2, 'border-opacity': 1,
        'font-weight': 700, 'color': t.text, 'min-zoomed-font-size': 6 } },
      // inside a group: what is chosen to bring out, what is drawn already
      { selector: 'node.chosen', style: { 'underlay-color': '#16a34a', 'underlay-opacity': 0.5, 'underlay-padding': 8,
        'underlay-shape': 'ellipse', 'font-weight': 700 } },
      { selector: 'node.already', style: { 'background-opacity': 0.4, 'border-style': 'dotted' } },
      { selector: 'node.insideparent', style: { 'font-size': 13, 'font-weight': 700, 'min-zoomed-font-size': 0 } },
      { selector: 'edge.groupedge', style: { 'line-style': 'dashed', 'line-dash-pattern': [3, 4],
        'target-arrow-shape': 'none', 'line-opacity': 0.45, 'label': '' } },
      // the time view: what is new is ringed, what was not seen lately fades
      { selector: 'node.newer', style: { 'outline-color': NEW_RING, 'outline-width': 3, 'outline-offset': 3,
        'outline-opacity': 1 } },
      { selector: 'node.stale', style: { 'opacity': 0.3 } },
      // the differences of a reconcile file: a dashed ring by kind
      ...Object.entries(DIFF_RINGS).map(([kind, ring]) => ({ selector: 'node.diff' + kind,
        style: { 'outline-color': ring.color, 'outline-width': 3, 'outline-offset': 5, 'outline-style': 'dashed',
          'outline-opacity': 1 } })),
      // what the focus's organization does not own, dimmed
      { selector: 'node.outscope', style: { 'opacity': 0.22, 'text-opacity': 0.5 } },
      // a proposal awaiting a decision
      { selector: 'edge.proposal', style: { 'line-color': '#f59e0b', 'target-arrow-color': '#f59e0b', 'width': ew(3.2),
        'line-style': 'dashed', 'line-dash-pattern': [4, 3], 'color': '#b45309', 'target-arrow-shape': 'none',
        'line-opacity': 0.95, 'loop-direction': '-45deg', 'loop-sweep': '-60deg', 'control-point-step-size': 50 } },
      // an attack path: red arrows through the assets it uses
      { selector: 'edge.attack', style: { 'line-color': '#ef4444', 'target-arrow-color': '#ef4444', 'width': ew(3.8),
        'target-arrow-shape': 'triangle', 'arrow-scale': 1, 'color': '#dc2626', 'font-weight': 700, 'font-size': 9,
        'min-zoomed-font-size': 6, 'line-opacity': 0.95, 'curve-style': 'bezier', 'z-index': 35 } },
      { selector: 'edge.attackvia', style: { 'width': ew(2.4), 'line-style': 'dashed', 'line-dash-pattern': [6, 3],
        'font-weight': 400 } },
      { selector: 'node.attacknode', style: { 'underlay-color': '#ef4444', 'underlay-opacity': 0.3, 'underlay-padding': 8,
        'underlay-shape': 'ellipse' } },
      { selector: 'node.attackend', style: { 'shape': 'star', 'background-fill': 'solid', 'background-image': 'none',
        'background-color': '#ef4444',
        'width': 34, 'height': 34, 'font-weight': 700, 'text-max-width': 220 } },
      // a large window draws its relations as plain lines
      { selector: 'edge.fast', style: { 'curve-style': 'haystack', 'haystack-radius': 0, 'target-arrow-shape': 'none',
        'label': '', 'transition-duration': 0 } },
      { selector: 'edge.signal.strong', style: { 'width': ew(3.2), 'line-dash-pattern': [8, 3] } },
      { selector: 'edge.signal.negative', style: { 'line-color': '#dc2626', 'target-arrow-color': '#dc2626',
        'color': '#dc2626', 'line-style': 'dotted' } },
      { selector: 'edge.signal.lowered', style: { 'line-opacity': 0.5, 'width': ew(2) } },
      // the relations a signal rests on
      { selector: 'edge.witness', style: { 'line-color': '#a855f7', 'target-arrow-color': '#a855f7', 'width': ew(2.6),
        'line-opacity': 0.75 } },
    ]).concat(Object.entries(DECISIONS).flatMap(([family, list]) => list.map(([d, , color]) => ({
      selector: 'node.dec-' + family + '-' + d, style: {
        'underlay-color': color, 'underlay-opacity': 0.4, 'underlay-padding': 9, 'underlay-shape': 'ellipse' } }))))
      .concat(state.popLabels ? [] : [{ selector: 'node, edge', style: { 'text-opacity': 0 } },
        { selector: NAMED, style: { 'text-opacity': 1 } }])
      .concat([
        // hovering an asset lights it and its neighbours, and fades the rest
        { selector: '.faded', style: { 'opacity': 0.12, 'text-opacity': 0 } },
        // what is lit is named whatever the zoom, unless that is turned off
        // (state.popLabels)
        { selector: 'node.lit', style: Object.assign({ 'z-index': 25 },
          state.popLabels ? { 'min-zoomed-font-size': 0 } : {}) },
        { selector: 'edge.lit', style: Object.assign({ 'line-opacity': 1, 'width': ew(3), 'line-color': t.accent,
          'target-arrow-color': t.accent, 'z-index': 25 }, state.popLabels ? { 'min-zoomed-font-size': 0 } : {}) },
        { selector: 'edge:selected', style: { 'line-color': t.accent, 'target-arrow-color': t.accent, 'width': ew(4.2),
          'line-opacity': 1, 'min-zoomed-font-size': 0, 'color': t.accent, 'z-index': 40 } },
        // a spotlight (a hosting party, a signal, an attack path) keeps what
        // it names bright and dims the rest until it is cleared
        { selector: '.spotdim', style: { 'opacity': 0.1, 'text-opacity': 0 } },
        { selector: '.spotnear', style: { 'opacity': 0.45 } },
        { selector: 'node.spot', style: { 'min-zoomed-font-size': 0, 'z-index': 22 } },
        { selector: 'edge.spot', style: { 'line-opacity': 1, 'width': ew(3), 'min-zoomed-font-size': 0, 'z-index': 22 } },
        // the relation under the pointer, so it is plain which one a click takes
        { selector: 'edge.hover', style: { 'line-color': t.accent, 'target-arrow-color': t.accent, 'width': ew(4.6),
          'line-opacity': 1, 'opacity': 1, 'min-zoomed-font-size': 0, 'text-opacity': 1, 'color': t.accent, 'z-index': 45 } },
        { selector: 'edge:selected', style: { 'line-color': t.accent, 'target-arrow-color': t.accent, 'width': ew(4.2),
          'line-opacity': 1, 'opacity': 1, 'min-zoomed-font-size': 0, 'color': t.accent, 'z-index': 40 } },
        { selector: '.hidden', style: { 'display': 'none' } },
      ]);
  }


  const cy = cytoscape({
    container: $('graph'),
    minZoom: 0.03,
    maxZoom: 4,
    style: styles(THEMES.light),
  });

  function touch(id) { state.touched.set(id, ++state.tick); }

  function display(n) {
    let label = n.label || n.id;
    if (label.length > 40) label = label.slice(0, 39) + '…';
    return label;
  }

  // typeColor is a type's colour from Amass; a type Amass gives none gets
  // one of its own, and the drawing is restyled to shade it.
  let restyle = 0;
  function typeColor(type) {
    if (!state.typeColors.has(type)) {
      const n = state.typeColors.size;
      state.typeColors.set(type, toHex(state.palette[type] || 'hsl(' + ((n * 137.5) % 360) + ',60%,55%)'));
      clearTimeout(restyle);
      restyle = setTimeout(applyTheme, 0);
    }
    return state.typeColors.get(type);
  }

  // sizeNodes makes an asset larger the more of the window it joins.
  function sizeNodes(nodes) {
    (nodes || cy.nodes()).forEach((n) => {
      if (n.hasClass('group')) return;
      const d = n.degree(false);
      n.data('size', Math.min(54, 16 + 4.5 * Math.sqrt(d)));
    });
  }

  // addNode draws an asset if it is not drawn, near the asset it came from.
  // ---- one asset, one place ----

  // An asset is drawn once. The overlays name some assets the database does
  // not hold, or that they could not match to it, by type and name: a stand-in
  // (a hosting party known by name, a related domain, an attack step's target).
  // A stand-in is drawn as the asset already drawn with its type and name, if
  // there is one, and an asset drawn later takes the place of a stand-in of
  // its type and name, with its relations.
  const drawnByKey = new Map();
  // aliases are the stand-ins drawn as another node, by their IDs
  const aliases = new Map();

  function isStandIn(id) {
    return id.startsWith(VIRTUAL) || id.startsWith(INFRA) || /^atk:\d+:/.test(id);
  }

  function assetKey(type, label) {
    return (type || '') + '\u0000' + String(label || '').trim().toLowerCase().replace(/\.$/, '');
  }

  // drawnID is the node an ID is drawn as
  function drawnID(id) {
    return aliases.get(id) || id;
  }

  cy.on('add', 'node', (ev) => {
    const n = ev.target;
    if (n.id().startsWith(GROUP)) return;
    const k = assetKey(n.data('type'), n.data('label'));
    if (!drawnByKey.has(k)) drawnByKey.set(k, new Set());
    drawnByKey.get(k).add(n.id());
  });
  cy.on('remove', 'node', (ev) => {
    const n = ev.target;
    const set = drawnByKey.get(assetKey(n.data('type'), n.data('label')));
    if (set) set.delete(n.id());
    for (const [from, to] of aliases) if (to === n.id() || from === n.id()) aliases.delete(from);
  });

  // sameAsset is a node drawn for the asset a key names, a stored one first
  function sameAsset(key, except) {
    const ids = [...(drawnByKey.get(key) || [])].filter((id) => id !== except);
    const id = ids.find((x) => !isStandIn(x)) || ids[0];
    return id ? cy.getElementById(id) : null;
  }

  // absorb puts node in the place of the stand-ins of its type and name: their
  // relations join node, and what marks them (a signal's finding, a layer, a
  // pin, the selection) marks node
  function absorb(node) {
    const key = assetKey(node.data('type'), node.data('label'));
    [...(drawnByKey.get(key) || [])].filter((id) => id !== node.id() && isStandIn(id)).forEach((id) => {
      const s = cy.getElementById(id);
      if (s.empty()) return;
      s.connectedEdges().forEach((e) => {
        const data = Object.assign({}, e.data());
        if (data.source === id) data.source = node.id();
        if (data.target === id) data.target = node.id();
        const classes = e.classes();
        e.remove();
        if (data.source !== data.target && cy.getElementById(data.id).empty()) {
          cy.add({ group: 'edges', classes, data });
        }
      });
      s.classes().filter((c) => c !== 'virtual').forEach((c) => node.addClass(c));
      ['layer', 'party', 'overlay', 'ring'].forEach((f) => {
        if (s.data(f) && !node.data(f)) node.data(f, s.data(f));
      });
      if (state.findings.has(id)) {
        state.findings.set(node.id(), (state.findings.get(node.id()) || []).concat(state.findings.get(id)));
        state.findings.delete(id);
      }
      state.signalEdges.forEach((v) => { if (v.nid === id) v.nid = node.id(); });
      if (state.pinned.delete(id)) state.pinned.add(node.id());
      if (state.selected === id) state.selected = node.id();
      s.remove();
      aliases.set(id, node.id());
    });
  }

  function addNode(n, near, index, count) {
    let node = cy.getElementById(drawnID(n.id));
    if (node.nonempty()) return node;
    const key = assetKey(n.type, n.label);
    if (isStandIn(n.id)) {
      const same = sameAsset(key);
      if (same && same.nonempty()) {
        aliases.set(n.id, same.id());
        return same;
      }
    }
    let pos = { x: 0, y: 0 };
    if (near && near.nonempty()) {
      const p = near.position();
      const r = LONGER * (80 + 14 * Math.sqrt(count || 1));
      const a = (2 * Math.PI * (index || 0)) / (count || 1);
      pos = { x: p.x + r * Math.cos(a), y: p.y + r * Math.sin(a) };
    }
    node = cy.add({ group: 'nodes', data: { id: n.id, type: n.type, label: n.label, display: display(n),
      color: typeColor(n.type), shape: typeShape(n.type), size: 16, owner: NO_OWNER,
      created: n.created_at || '', seen: n.last_seen || '' }, position: pos });
    applyOwner(node);
    applyFilter(node);
    applyTimeTo(node);
    applyDiffTo(node);
    touch(n.id);
    if (!isStandIn(n.id)) absorb(node);
    return node;
  }

  // edgeID keeps a relation's ID apart from the assets' IDs, which the
  // database numbers separately
  function edgeID(id) { return 'rel:' + id; }

  function addEdge(e) {
    if (cy.getElementById(edgeID(e.id)).nonempty()) return;
    const source = drawnID(e.from);
    const target = drawnID(e.to);
    if (source === target || cy.getElementById(source).empty() || cy.getElementById(target).empty()) return;
    // the view of hosting draws the stored relations it shows itself
    if (cy.getElementById(hostingID(source, target, e.label)).nonempty()) return;
    const edge = cy.add({ group: 'edges', data: { id: edgeID(e.id), source, target, label: e.label } });
    applyFilter(edge);
  }

  function hostingID(from, to, label) { return 'inf:' + from + ':' + to + ':' + label; }

  // ---- the relations between what is drawn ----

  // unlinked are the stored assets just drawn, whatever drew them, whose
  // relations to the rest of the drawing are not read yet. What brings an
  // asset in knows the relation it was brought in by, and no others.
  const unlinked = new Set();
  let linkTimer = 0;
  cy.on('add', 'node', (ev) => {
    const n = ev.target;
    if (n.id().startsWith(GROUP) || isStandIn(n.id())) return;
    unlinked.add(n.id());
    clearTimeout(linkTimer);
    linkTimer = setTimeout(linkDrawn, 150);
  });

  // linkDrawn draws every stored relation between two drawn assets, one of
  // them just drawn or named by ids.
  async function linkDrawn(ids) {
    clearTimeout(linkTimer);
    (ids || []).forEach((id) => unlinked.add(id));
    const stored = cy.nodes().not('.group').map((n) => n.id()).filter((id) => !isStandIn(id));
    const fresh = stored.filter((id) => unlinked.has(id));
    unlinked.clear();
    if (!fresh.length || stored.length < 2) return;
    let found;
    try {
      found = await apiPost('links', { ids: stored, new: fresh.length < stored.length ? fresh : [] });
    } catch (err) {
      // read with the next assets drawn
      fresh.forEach((id) => unlinked.add(id));
      return;
    }
    const before = cy.edges().length;
    cy.batch(() => found.edges.forEach(addEdge));
    if (cy.edges().length === before) return;
    afterAdding([]);
    if (state.spot) applySpot();
    schedule3D();
  }

  function applyFilter(ele) {
    if (ele.isNode()) ele.toggleClass('hidden', state.hiddenTypes.has(ele.data('type')));
    else {
      ele.toggleClass('hidden', !ele.hasClass('groupedge') && state.hiddenLabels.has(ele.data('label')));
      ele.toggleClass('fast', state.fast);
    }
  }

  // updateFast draws the relations as plain lines once there are many.
  function updateFast() {
    const fast = cy.edges().length > FAST_EDGES;
    if (fast === state.fast) return;
    state.fast = fast;
    cy.edges().toggleClass('fast', fast);
  }

  // ---- groups ----

  // addGroup draws a group for count neighbours of a type not drawn yet.
  function addGroup(of, type, count, index, total) {
    const id = GROUP + of + ':' + type;
    let g = cy.getElementById(id);
    const display = count.toLocaleString() + ' ' + type;
    const size = Math.min(70, 28 + 11 * Math.log10(count + 1));
    if (g.nonempty()) {
      g.data({ count, display, size });
      return g;
    }
    const near = cy.getElementById(of);
    const p = near.nonempty() ? near.position() : { x: 0, y: 0 };
    const r = 150 + 8 * total;
    const a = (2 * Math.PI * index) / Math.max(total, 1) + Math.PI / 7;
    g = cy.add({ group: 'nodes', classes: 'group', data: { id, of, type, count, label: display, display,
      color: typeColor(type), shape: typeShape(type), size, owner: typeColor(type) },
    position: { x: p.x + r * Math.cos(a), y: p.y + r * Math.sin(a) } });
    cy.add({ group: 'edges', classes: 'groupedge', data: { id: 'gedge:' + id, source: of, target: id, label: '' } });
    applyFilter(g);
    touch(id);
    return g;
  }

  // openGroup brings in the next page of a group's neighbours, beside it.
  async function openGroup(id) {
    const g = cy.getElementById(id);
    if (g.empty()) return;
    const of = g.data('of');
    const type = g.data('type');
    if (cy.getElementById(of).empty()) {
      cy.remove(g);
      return;
    }
    state.hiddenTypes.delete(type);
    const count = g.data('count');
    const r = await expand(of, { types: [type], labels: filterLabels(), limit: GROUP_PAGE, near: id });
    // an asset with more neighbours than one read gives has at least as many
    // left as the group said, less those just brought in
    const left = r.next ? Math.max(r.total - r.shown, r.capped ? count - r.fresh : 0) : 0;
    if (left <= 0) {
      if (state.selected === id) state.selected = '';
      cy.remove(g);
    } else {
      g.data({ count: left, display: left.toLocaleString() + ' more ' + type, label: left + ' more ' + type });
    }
    renderTypes();
    updateShown();
  }

  // broughtBy is what an asset brought into the drawing, and what those
  // brought in after them, with its groups: all that putting it away removes.
  // The focus, pinned assets and the asset itself stay.
  function broughtBy(id) {
    const out = new Set();
    const walk = (of) => {
      cy.nodes().forEach((n) => {
        if (out.has(n.id())) return;
        if (n.data('via') === of || (n.hasClass('group') && n.data('of') === of)) {
          if (n.id() === state.focus || state.pinned.has(n.id()) || n.id() === id) return;
          out.add(n.id());
          walk(n.id());
        }
      });
    };
    walk(id);
    return out;
  }

  // putAway removes what an asset brought in, so it can be brought in again.
  function putAway(id) {
    const gone = broughtBy(id);
    if (!gone.size) return 0;
    cy.remove(cy.nodes().filter((n) => gone.has(n.id())));
    gone.forEach((g) => { state.touched.delete(g); state.expansions.delete(g); });
    state.expansions.delete(id);
    const n = cy.getElementById(id);
    if (n.nonempty() && !n.hasClass('group')) n.data('display', display(n.data()));
    if (gone.has(state.selected)) state.selected = '';
    pruneGroups();
    updateFast();
    sizeNodes();
    renderOwners();
    scheduleTypes();
    updateShown();
    schedule3D();
    return gone.size;
  }

  // pruneGroups removes the groups whose asset left the drawing.
  function pruneGroups() {
    cy.remove(cy.nodes('.group').filter((g) => cy.getElementById(g.data('of')).empty()));
  }

  // makeRoom lets the assets touched longest ago leave until the drawing is
  // within its limit; the focus, the pinned and the selected stay.
  function makeRoom() {
    const nodes = cy.nodes();
    const over = nodes.length - state.limit;
    if (over > 0) dropOldest(nodes, over);
    // the relations are held within several times the limit too
    const edges = cy.edges();
    const extra = edges.length - state.limit * 10;
    state.cut = extra > 0;
    if (extra > 0) {
      const age = (e) => Math.max(state.touched.get(e.data('source')) || 0, state.touched.get(e.data('target')) || 0);
      cy.remove(edges.sort((a, b) => age(a) - age(b)).slice(0, extra));
    }
  }

  // room is how many assets a view that fills the window can bring in beside
  // what stays in it.
  function room() { return Math.max(50, state.limit - 1 - state.pinned.size); }

  function dropOldest(nodes, over) {
    const keep = (id) => id === state.focus || id === state.selected || state.pinned.has(id);
    const old = nodes.filter((n) => !keep(n.id()))
      .sort((a, b) => (state.touched.get(a.id()) || 0) - (state.touched.get(b.id()) || 0))
      .slice(0, over);
    old.forEach((n) => { state.touched.delete(n.id()); state.expansions.delete(n.id()); });
    cy.remove(old);
    pruneGroups();
  }

  function updateShown() {
    if (state.inside) {
      const i = state.inside;
      $('shown').textContent = 'Inside a group: ' + i.shown.toLocaleString() + ' of ' + i.total.toLocaleString() + ' ' + i.type;
      return;
    }
    const s = state.summary;
    let text = 'Showing ' + cy.nodes().not('.group').length.toLocaleString() + ' assets, ' + cy.edges().length.toLocaleString() + ' relations';
    if (state.cut) text += ' (too many: some are left out)';
    if (s) text += ' of ' + (s.exact ? '' : 'at least ') + s.total_assets.toLocaleString() + ' assets' +
      (s.exact ? ', ' + s.total_relations.toLocaleString() + ' relations' : '');
    $('shown').textContent = text;
  }

  // ---- travelling ----

  function filterKey(f) { return JSON.stringify([f.direction || '', f.types || [], f.labels || []]); }

  // filterTypes and filterLabels are what the filters show: nothing is
  // sent when nothing is hidden.
  function filterTypes() {
    return allOrList(visible(state.summary ? state.summary.assets.map((c) => c.type) : [], state.hiddenTypes),
      state.hiddenTypes);
  }

  function filterLabels() {
    return allOrList(visible(state.summary ? state.summary.relations.map((c) => c.label) : [], state.hiddenLabels),
      state.hiddenLabels);
  }

  // expand brings in the next page of an asset's neighbours, those the
  // filters show unless f names its own. An asset with many neighbours has
  // them summarised: the types with a few are drawn, and each other type is
  // a group, opened a page at a time.
  async function expand(id, f) {
    f = f || {};
    const explicit = f.types !== undefined || f.labels !== undefined || !!f.direction;
    const types = f.types !== undefined ? f.types : filterTypes();
    const labels = f.labels !== undefined ? f.labels : filterLabels();
    const key = filterKey({ direction: f.direction, types, labels });
    const done = state.expansions.get(id) || new Map();
    const at = done.get(key);
    if (at && at.next === 0) return at;
    const near = cy.getElementById(id);
    const anchor = f.near ? cy.getElementById(f.near) : near;
    if (!explicit && !at) {
      const peek = await api('neighbors', { id, types, labels, limit: 1 });
      if (peek.total > GROUP_AT) return expandGrouped(id, peek, labels, key);
    }
    // a page whose assets are all drawn already brings nothing new: read on,
    // a few pages at most
    let offset = at ? at.next : 0;
    let page;
    let brought = 0;
    for (let tries = 0; tries < 5; tries++) {
      page = await api('neighbors', { id, direction: f.direction, types, labels, offset, limit: f.limit || PAGE });
      const fresh = page.nodes.filter((n) => cy.getElementById(n.id).empty()).length;
      page.nodes.forEach((n, i) => {
        const isNew = cy.getElementById(n.id).empty();
        const node = addNode(n, anchor, i, page.nodes.length);
        // what an asset brought in can be put away again
        if (isNew && node && node.nonempty()) node.data('via', id);
      });
      page.edges.forEach(addEdge);
      offset += page.nodes.length;
      brought += fresh;
      if (fresh > 0 || !page.next) break;
    }
    // before the drawing is arranged, so its relations take part
    await linkDrawn();
    const shown = offset;
    const result = { next: page.next || 0, total: page.total, shown, capped: !!page.capped, fresh: brought };
    done.set(key, result);
    state.expansions.set(id, done);
    touch(id);
    if (!explicit) near.data('display', display(near.data()) + (result.next ? '  +' + (result.total - shown) : ''));
    afterAdding(page.nodes.map((n) => n.id));
    return result;
  }

  // expandGrouped draws the few of each small type and a group for each
  // large one.
  async function expandGrouped(id, peek, labels, key) {
    const node = cy.getElementById(id);
    const drawn = new Map();
    node.neighborhood('node').not('.group').forEach((n) => drawn.set(n.data('type'), (drawn.get(n.data('type')) || 0) + 1));
    const counts = Object.entries(peek.by_type || {}).filter(([t]) => !state.hiddenTypes.has(t))
      .map(([t, n]) => [t, Math.max(0, n - (drawn.get(t) || 0))]).filter(([, n]) => n > 0);
    const small = counts.filter(([, n]) => n <= SMALL_TYPE).map(([t]) => t);
    const large = counts.filter(([, n]) => n > SMALL_TYPE).sort((a, b) => b[1] - a[1]);
    if (small.length) await expand(id, { types: small, labels });
    large.forEach(([t, n], i) => addGroup(id, t, n, i, large.length));
    const result = { next: 0, total: peek.total, shown: peek.total };
    const done = state.expansions.get(id) || new Map();
    done.set(key, result);
    state.expansions.set(id, done);
    node.data('display', display(node.data()));
    touch(id);
    afterAdding([]);
    return result;
  }

  // afterAdding keeps the drawing within its limit and the panel current.
  function afterAdding(ids) {
    makeRoom();
    updateFast();
    if (ids.length) fetchOwners(ids);
    scheduleTypes();
    updateShown();
    if (state.diffs) applyDiffs();
  }

  function visible(all, hidden) { return all.filter((v) => !hidden.has(v)); }
  // allOrList sends no filter when nothing is hidden.
  function allOrList(list, hidden) { return hidden.size === 0 ? [] : list; }

  async function focus(id, opts) {
    opts = opts || {};
    if (state.inside) await leaveGroup();
    let node = cy.getElementById(id);
    if (node.empty()) {
      const d = await api('asset', { id });
      node = addNode(d.asset);
      fetchOwners([id]);
    }
    cy.nodes().removeClass('focus');
    node.addClass('focus');
    state.focus = id;
    state.target = id;
    setTimeout(applyScope, 0);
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
      $('addressBox').hidden = true;
      $('viewKey').hidden = true;
      await expand(id);
    }
    if (!opts.noOverlay) await refreshOverlays();
    // another focus chosen meanwhile (Back, pressed quickly) has the last word
    if (state.focus !== id) return;
    if (!opts.keepLayout) arrange();
    if (!opts.noSelect) select(id);
    saveHash();
    // a chart that is open is of the focus, so it follows it
    if (state.chart && !$('chartPane').hidden && !lastChartOf(id)) drawChart(state.chart).catch(showError);
  }

  // ---- the page: colour scheme, panels, 2D or 3D ----

  const darkQuery = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

  // THEME_NAMES are the colour schemes: auto follows the computer, with
  // the control room when it is dark and studio light when it is light
  const THEME_NAMES = ['auto', 'dark', 'graphite', 'light'];

  function resolvedTheme() {
    if (state.theme !== 'auto' && THEME_NAMES.includes(state.theme)) return state.theme;
    return darkQuery && darkQuery.matches ? 'dark' : 'light';
  }

  function applyTheme() {
    const t = resolvedTheme();
    document.documentElement.dataset.theme = t;
    cy.style(styles(THEMES[t]));
    if (view3d) view3d.setTheme(t);
    $('theme').value = state.theme;
    if (charts && lastChart) redrawChart();
  }

  function applyPanels() {
    $('panel').hidden = !state.panel;
    $('details').hidden = !state.details;
    $('togglePanel').setAttribute('aria-pressed', String(state.panel));
    $('toggleDetails').setAttribute('aria-pressed', String(state.details));
    $('winPanel').setAttribute('aria-checked', String(state.panel));
    $('winDetails').setAttribute('aria-checked', String(state.details));
    cy.resize();
    fit3D();
  }

  function setDims(d) {
    state.dims = d;
    $('dims2').setAttribute('aria-pressed', String(d === 2));
    $('dims3').setAttribute('aria-pressed', String(d === 3));
    $('layout').disabled = d === 3;
    $('arrange').disabled = d === 3;
    $('turn').hidden = d !== 3;
  }

  // ---- export ----

  // exportWindow has the server write what is shown (the assets and
  // relations the filters show) as a file for another tool.
  async function exportWindow(format) {
    const nodes = cy.nodes().not('.hidden, .group').map((n) => {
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

  // ---- charts ----

  // The charts are drawn with Apache ECharts (explorercharts.js), loaded
  // only when a chart is first asked for. The lenses' charts are the numbers
  // amass export chart and the chart tool draw as pictures; the hosting
  // flow is drawn from the infrastructure view, and the timeline from the
  // drawing itself.
  let charts = null;
  let chartsLoading = null;
  let lastChart = null;
  // CHART_NAMES name the charts in the menu, those drawn here first
  const CHART_NAMES = { flow: 'Hosting', timeline: 'First stored',
    owners: 'By organization', fixes: 'Fixes that break most paths',
    review: 'Proposals to review',
    types: 'Assets by type', ports: 'Services by port', products: 'Software',
    hosts: 'Ports by host', expiry: 'Certificate expiry',
    certs: 'Certificate findings', issuers: 'Certificate authorities', concentration: 'Reliance on one provider',
    changes: 'Changes, by type' };

  function loadCharts() {
    if (window.AmassCharts) return Promise.resolve();
    if (!chartsLoading) {
      chartsLoading = loadScript('echarts.min.js').then(() => loadScript('explorercharts.js'));
      chartsLoading.catch(() => { chartsLoading = null; });
    }
    return chartsLoading;
  }

  // drawChart draws a chart of the focus, in the pane under the drawing:
  // selecting an asset, which a click on a chart does, never changes what a
  // chart is of. A chart asked for while another is shown takes the other
  // away at once, so a slow chart or one that cannot be drawn never leaves
  // the earlier one looking like the answer; forID draws it of that asset in
  // place of the focus.
  // lastChartOf reports whether the chart shown is of id already
  function lastChartOf(id) { return !!lastChart && lastChart.of === id; }

  async function drawChart(kind, forID) {
    const id = forID || state.focus || state.selected;
    if (!id) return;
    const node = cy.getElementById(id);
    const of = node.nonempty() ? node.data('label') : id;
    state.chart = kind;
    $('chartKind').value = kind;
    $('chartPane').hidden = false;
    $('chartNote').textContent = 'Drawing…';
    lastChart = null;
    if (charts) charts.clear();
    chartMessage(['Drawing ' + (CHART_NAMES[kind] || kind).toLowerCase() + ', of ' + of + '…']);
    saveHash();
    try {
      await loadCharts();
      if (!charts) {
        charts = window.AmassCharts.create($('chartBox'), { theme: resolvedTheme(),
          onPick: (p) => { pickFromChart(p.ids, p.label).catch(showError); } });
        window.addEventListener('resize', () => { if (charts) charts.resize(); });
      }
      let data;
      if (kind === 'flow') {
        data = await api('infrastructure', { id });
      } else if (kind === 'timeline') {
        data = cy.nodes().not('.hidden, .group').map((n) => ({ id: n.id(), type: n.data('type'),
          created_at: n.data('created') }));
      } else if (kind === 'owners') {
        data = ownersChart();
      } else if (kind === 'fixes') {
        data = fixesChart(await api('attack_paths', { id }));
      } else if (kind === 'review') {
        data = reviewChart(await api('proposals'));
      } else {
        data = await api('chart', { id, kind });
      }
      if (state.chart !== kind) return;
      lastChart = { kind, data, of: id };
      redrawChart();
      chartMessage(null);
      if (state.selected) charts.mark([state.selected]);
      $('chartNote').textContent = kind === 'review' ? 'of the whole database' :
        kind === 'owners' || kind === 'timeline' ? 'of what is drawn' : 'of ' + of;
    } catch (err) {
      if (state.chart !== kind) return;
      lastChart = null;
      if (charts) charts.clear();
      const why = String(err.message || err);
      $('chartNote').textContent = why;
      // a chart of the focus that cannot be drawn can be of the asset whose
      // details are open
      const other = state.selected && state.selected !== id ? state.selected : '';
      const otherNode = cy.getElementById(other);
      chartMessage([(CHART_NAMES[kind] || kind) + ' cannot be drawn of ' + of + '.', why], other ? {
        text: 'Draw it of ' + (otherNode.nonempty() ? otherNode.data('label') : other) + ', the selection',
        go: () => drawChart(kind, other).catch(showError) } : null);
    }
  }

  // chartMessage shows lines over the chart pane in place of a chart, with
  // a button when there is something to do; null takes it away.
  function chartMessage(lines, action) {
    const box = $('chartMsg');
    box.hidden = !lines;
    box.classList.toggle('error', !!action || (lines && lines.length > 1));
    if (!lines) return;
    box.replaceChildren(el('div', lines[0]));
    lines.slice(1).forEach((l) => box.append(el('div', l, 'why')));
    if (action) {
      const b = el('button', action.text);
      b.type = 'button';
      b.addEventListener('click', action.go);
      box.append(b);
    }
  }

  // redrawChart draws the last chart again, in the colour scheme shown
  function redrawChart() {
    const t = resolvedTheme();
    charts.setTheme(t);
    const { kind, data } = lastChart;
    if (kind === 'flow') charts.flow(data, THEMES[t]);
    else if (kind === 'owners') charts.treemap(data, THEMES[t]);
    else if (data.matrix) charts.grid(data, THEMES[t]);
    else if (data.dates) charts.dates(data, THEMES[t]);
    else if (kind === 'timeline') charts.timeline(data, Object.fromEntries(state.typeColors), THEMES[t]);
    else charts.bars(data, THEMES[t]);
  }

  // ownersChart groups what is drawn by its owner, and each owner's assets
  // by type, from the owners the drawing already knows
  function ownersChart() {
    const groups = new Map();
    cy.nodes().not('.hidden, .group').forEach((n) => {
      const w = ownerOf(n.id());
      const key = w && !w.standIn ? w.id : '';
      if (!groups.has(key)) {
        groups.set(key, { name: key ? w.label : 'Not known', id: key,
          color: key ? ownerColor(key) : THEMES[resolvedTheme()].faint, types: new Map() });
      }
      const g = groups.get(key);
      if (!g.types.has(n.data('type'))) g.types.set(n.data('type'), []);
      g.types.get(n.data('type')).push(n.id());
    });
    return { title: 'Assets by organization', subtitle: cy.nodes().not('.hidden, .group').length.toLocaleString() +
      ' assets drawn, by the organization they belong to and type; a name is a link to it',
    groups: [...groups.values()].map((g) => ({ name: g.name, id: g.id, color: g.color,
      children: [...g.types].map(([type, ids]) => ({ name: type, value: ids.length, ids,
        color: state.typeColors.get(type) || '#94a3b8' })) })) };
  }

  // LIKELIHOOD_ROLES colour a fix by how likely the paths it breaks are
  const LIKELIHOOD_ROLES = { high: 'bad', medium: 'warn', low: 'good' };

  // fixesChart is the fixes of an attack plan, those breaking the most paths
  // first
  function fixesChart(v) {
    const fixes = (v.fixes || []).slice(0, 15);
    if (!fixes.length) throw new Error('the attack plan found no paths to break');
    // a fix stands for the stored assets of the step it fixes
    const targets = (f) => ((v.steps || [])[f.step] || {}).targets || [];
    return { title: 'Fixes that break most paths — ' + ((v.subject || {}).label || ''),
      subtitle: 'red: they break the likeliest paths · amber: likely · green: less likely', unit: 'paths',
      labels: fixes.map((f) => f.title), series: [{ values: fixes.map((f) => f.paths),
        colors: fixes.map((f) => LIKELIHOOD_ROLES[f.likelihood] || 'accent'),
        members: fixes.map((f) => targets(f).map((t) => t.id).filter(Boolean)) }] };
  }

  // reviewChart counts the proposals awaiting review, by kind
  function reviewChart(v) {
    const kinds = Object.entries(v.kinds || {}).sort((a, b) => b[1] - a[1]);
    if (!kinds.length) throw new Error('no proposals are awaiting review');
    // a kind stands for the assets its proposals are about
    const assetsOf = (kind) => [...new Set((v.proposals || []).filter((p) => p.kind === kind)
      .flatMap((p) => (p.assets || []).map((a) => a.id)))];
    return { title: 'Proposals to review', unit: 'proposals',
      subtitle: (v.total || 0).toLocaleString() + ' in all' + (v.truncated ? ', more than are read' : ''),
      labels: kinds.map(([k]) => k.replace(/_/g, ' ')), series: [{ values: kinds.map(([, n]) => n),
        members: kinds.map(([k]) => assetsOf(k)) }] };
  }

  // PICK_BRING bounds the assets one click on a chart brings into the
  // drawing
  const PICK_BRING = 50;

  // pickFromChart selects what a chart's mark stands for: one asset is
  // selected, its details shown; several are lit together and listed in
  // the details pane. Those not drawn are brought in first, up to
  // PICK_BRING, linked to what is drawn.
  async function pickFromChart(ids, label, from) {
    ids = [...new Set((ids || []).filter(Boolean))];
    if (!ids.length) {
      if (!from) $('chartNote').textContent = 'nothing stored stands behind ' + label;
      return;
    }
    const brought = await bringAssets(ids, PICK_BRING);
    const drawn = ids.map(drawnID).filter((id) => cy.getElementById(id).nonempty());
    if (ids.length === 1) {
      clearSpot();
      await showAsset(ids[0]);
      return;
    }
    spotlight((from ? 'diffs:' : 'chart:') + label, label, () => {
      let c = cy.collection();
      drawn.forEach((id) => { c = c.union(cy.getElementById(id)); });
      return { main: c };
    }, true);
    renderPicked(label, ids, drawn, brought.left, from);
    if (charts && !from) charts.mark(ids);
  }

  // bringAssets draws the assets of ids that are not drawn, at most limit of
  // them, with their relations to what is drawn. left counts those it did
  // not bring.
  async function bringAssets(ids, limit) {
    const missing = ids.filter((id) => cy.getElementById(drawnID(id)).empty());
    const take = missing.slice(0, limit);
    if (!take.length) return { added: 0, left: 0 };
    if (state.inside) await leaveGroup();
    const near = cy.getElementById(state.focus);
    const added = [];
    for (const [i, id] of take.entries()) {
      try {
        const d = await api('asset', { id }, true);
        const n = addNode(d.asset, near, i, take.length);
        if (n && n.nonempty()) {
          n.data('via', 'chart');
          added.push(n.id());
        }
      } catch (err) {
        // an asset that cannot be read is not drawn
      }
    }
    await linkDrawn();
    const hosts = [];
    for (const id of added) {
      // a service linked to nothing drawn comes with the host it runs on,
      // so it is not drawn on its own
      const n = cy.getElementById(id);
      if (n.data('type') !== 'Service' || n.connectedEdges().nonempty()) continue;
      try {
        const page = await api('neighbors', { id, types: [...SERVICE_HOSTS], limit: 3 }, true);
        page.nodes.forEach((h, i) => {
          const fresh = cy.getElementById(drawnID(h.id)).empty();
          const hn = addNode(h, n, i, page.nodes.length);
          if (fresh && hn && hn.nonempty()) {
            hn.data('via', 'chart');
            hosts.push(hn.id());
          }
        });
      } catch (err) {
        // its host is drawn when it is opened
      }
    }
    await linkDrawn();
    if (added.length) afterAdding(added.concat(hosts));
    return { added: added.length, left: missing.length - take.length };
  }

  // showAsset selects the asset a link names: it is brought into the drawing
  // if it is not there, and its details are shown. The focus stays where it
  // is: only its own controls (Make focus, the search, the trail) move it.
  async function showAsset(id) {
    await bringAssets([id], 1);
    // the link can be followed from inside a group, to what is outside it
    if (state.inside && !state.inside.nodes.has(id)) await leaveGroup();
    const n = cy.getElementById(drawnID(id));
    cy.elements(':selected').unselect();
    if (n.nonempty()) {
      n.select();
      cy.animate({ center: { eles: n } }, { duration: 300 });
    }
    await select(n.nonempty() ? n.id() : id);
  }

  // SERVICE_HOSTS are the types a service runs on: a chart brings a service
  // in with them
  const SERVICE_HOSTS = new Set(['IPAddress', 'FQDN']);

  // renderPicked lists what a chart's mark stands for in the details pane,
  // each a link to its details.
  function renderPicked(label, ids, drawn, left, from) {
    state.selected = '';
    state.selectedEdge = '';
    const box = $('details');
    const list = el('ul', null, 'plist picked');
    ids.forEach((id) => {
      const n = cy.getElementById(drawnID(id));
      const b = el('button', null, 'link');
      b.type = 'button';
      const badge = el('span', n.nonempty() ? n.data('type') : 'not drawn', 'badge');
      badge.style.background = n.nonempty() ? n.data('color') : '#94a3b8';
      b.append(badge, document.createTextNode(' ' + (n.nonempty() ? n.data('label') : id)));
      b.title = 'Show its details';
      b.addEventListener('click', () => {
        if (n.nonempty()) {
          cy.$(':selected').unselect();
          n.select();
        }
        select(n.nonempty() ? n.id() : id);
      });
      const li = el('li');
      li.append(b);
      list.append(li);
    });
    const say = ids.length.toLocaleString() + ' assets' + (left ? ', ' + left.toLocaleString() +
      ' of them not drawn: one click brings in at most ' + PICK_BRING : '');
    box.replaceChildren(el('h2', label), el('div', 'From ' + (from || 'the chart') + ' · ' + say, 'muted'), list);
  }

  function closeChart() {
    $('chartPane').hidden = true;
    state.chart = '';
    lastChart = null;
    chartMessage(null);
    saveHash();
  }

  // ---- 3D ----

  // The 3D view draws the same window as the 2D one, with 3d-force-graph,
  // loaded only when it is first chosen; explorer3d.js gives it its look.
  let fg = null;
  let view3d = null;
  let fgLoading = null;
  let fgTimer = 0;
  const fgNodes = new Map();

  function loadScript(name, what) {
    return new Promise((resolve, reject) => {
      const script = document.createElement('script');
      script.src = base + '/static/' + name;
      script.onload = resolve;
      script.onerror = () => reject(new Error((what || 'the 3D view') + ' could not be loaded'));
      document.head.append(script);
    });
  }

  function load3D() {
    if (window.Amass3D) return Promise.resolve();
    if (!fgLoading) {
      fgLoading = loadScript('3d-force-graph.min.js').then(() => loadScript('explorer3d.js'));
      fgLoading.catch(() => { fgLoading = null; });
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
      view3d = window.Amass3D.create(box, {
        theme: resolvedTheme(),
        state: () => ({ focus: state.focus, selected: state.selected, selectedEdge: state.selectedEdge,
          labels: state.popLabels }),
        // the library may show a tooltip as markup: a label is given escaped
        tooltip: (n) => escapeHTML(n.label + ' (' + n.type + ')'),
        linkTooltip: (l) => escapeHTML(l.label),
        onNode: (n) => select(n.id),
        onNodeMore: (n) => bringIn(n.id).catch(showError),
        onLink: (l) => {
          const edge = cy.getElementById(l.id);
          if (edge.nonempty()) pickEdge(edge);
        },
        onBackground: () => clearSpot(),
        segDist,
        reach: EDGE_REACH,
      });
      fg = view3d.fg;
      view3d.turn(state.turn);
      window.addEventListener('resize', fit3D);
    }
    const first = !fg.graphData().nodes.length;
    fg.width(box.clientWidth).height(box.clientHeight).resumeAnimation();
    sync3D();
    // the first time, the camera comes in to fit the drawing once it settles
    if (first) setTimeout(() => { if (state.dims === 3) fg.zoomToFit(600, 40); }, 1800);
  }

  // sync3D gives the 3D view what the 2D drawing shows, keeping the
  // positions of the assets it already placed.
  function sync3D() {
    clearTimeout(fgTimer);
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
      o.label = n.hasClass('group') ? n.data('display') + ' not drawn yet' : n.data('label');
      o.type = n.data('type');
      o.color = n.hasClass('byparty') ? n.data('partyColor') : n.data('color');
      o.dim = n.hasClass('spotdim');
      o.size = n.data('size') || 16;
      o.group = n.hasClass('group');
      o.halo = haloOf(n);
      nodes.push(o);
    });
    for (const id of [...fgNodes.keys()]) if (!keep.has(id)) fgNodes.delete(id);
    // the relations of one pair bow apart, or each would hide the one before
    const pairs = new Map();
    const shown = cy.edges().not('.hidden').filter((e) => keep.has(e.data('source')) && keep.has(e.data('target')));
    const pairOf = (e) => [e.data('source'), e.data('target')].sort().join('\u0000');
    shown.forEach((e) => { pairs.set(pairOf(e), (pairs.get(pairOf(e)) || 0) + 1); });
    const nth = new Map();
    const links = shown
      .map((e) => ({ id: e.id(), source: e.data('source'), target: e.data('target'), label: e.data('label'),
        signal: e.hasClass('signal'), dim: e.hasClass('spotdim'), lit: e.hasClass('spot'),
        attack: e.hasClass('attack'), proposal: e.hasClass('proposal'), ...bow(e) }));
    function bow(e) {
      const pair = pairOf(e);
      const of = pairs.get(pair);
      const i = nth.get(pair) || 0;
      nth.set(pair, i + 1);
      // turned about the line between the two, evenly; one drawn the other
      // way is turned from the other side
      const back = e.data('source') > e.data('target') ? Math.PI : 0;
      return of > 1 ? { bend: 0.18, turn: back + (2 * Math.PI * i) / of } : { bend: 0, turn: 0 };
    }
    view3d.setData(nodes, links);
    // the camera goes to a new focus
    if (state.focus !== focused3D) {
      const first = focused3D === null;
      focused3D = state.focus;
      if (!first) setTimeout(() => nav3D('center'), 900);
    }
  }

  // haloOf is the colour of the dashed ring a drawn asset carries in 3D,
  // as it does in 2D: a reconcile file's difference first, then what is
  // new; '' for none
  function haloOf(n) {
    for (const [kind, ring] of Object.entries(DIFF_RINGS)) {
      if (n.hasClass('diff' + kind)) return ring.color;
    }
    return n.hasClass('newer') ? NEW_RING : '';
  }

  // focused3D is the focus the 3D camera last went to
  let focused3D = null;

  // mark3D shows a new selection in 3D
  function mark3D() {
    if (view3d && state.dims === 3) view3d.marks();
  }

  function schedule3D() {
    if (state.dims !== 3) return;
    clearTimeout(fgTimer);
    fgTimer = setTimeout(sync3D, 200);
  }

  function fit3D() {
    if (fg && state.dims === 3) fg.width($('graph3d').clientWidth).height($('graph3d').clientHeight);
  }

  // LONGER is how much a layout is stretched, so the lines are long enough
  // to follow and to read between
  const LONGER = 1.4;

  // arranging is the arrangement made last: one still moving when another
  // is asked for stops, or it would set the view back when it ends
  let arranging = null;

  function arrange() {
    scheduleMap();
    if (arranging) {
      arranging.stop();
      cy.nodes().stop(true);
      cy.stop(true);
      arranging = null;
    }
    if (state.dims === 3) {
      show3D(true).catch(showError);
      return;
    }
    if (!$('graph3d').hidden) show3D(false);
    const n = cy.getElementById(state.focus);
    let options;
    if (state.layout === 'hierarchy') {
      options = { name: 'breadthfirst', roots: n.nonempty() ? n : undefined, directed: false, spacingFactor: 1.6 };
    } else if (state.layout === 'layers') {
      options = layersLayout();
    } else if (state.layout === 'owners') {
      options = ownersLayout();
    } else if (state.layout === 'radial') {
      const dj = n.nonempty() ? cy.elements().dijkstra({ root: n, directed: false }) : null;
      options = { name: 'concentric', minNodeSpacing: 12, spacingFactor: LONGER, levelWidth: () => 1,
        concentric: (node) => {
          const ring = node.hasClass('fam-domains') ? (state.findings.get(node.id()) || [])
            .filter((x) => x.family === 'domains').map((x) => x.f.decision)[0] : '';
          if (ring) return 50 - RINGS.findIndex(([r]) => r === ring);
          if (!dj) return 0;
          const d = dj.distanceTo(node);
          return 100 - (isFinite(d) ? Math.min(d, 99) : 99);
        } };
    } else if (cy.nodes().length > FORCE_AT) {
      options = forceLayout();
    } else {
      options = { name: 'cose', randomize: false, nodeRepulsion: () => 9000, idealEdgeLength: () => 70,
        edgeElasticity: () => 80, gravity: 0.35, numIter: 1000, nodeOverlap: 8, spacingFactor: LONGER };
    }
    // a window of moderate size settles in motion; a large one at once
    const animate = cy.nodes().length <= 400 && options.name !== 'preset';
    const layout = cy.layout(Object.assign({ fit: true, padding: 40, animate: animate ? (options.name === 'cose' ? 'end' : true) : false,
      animationDuration: 550, animationEasing: 'ease-out-cubic' }, options));
    // a few assets are not blown up to fill the window
    arranging = layout;
    layout.one('layoutstop', () => {
      if (arranging !== layout) return;
      arranging = null;
      if (cy.zoom() > 1.2) {
        cy.zoom(1.2);
        cy.center();
      }
      clearOfKey();
    });
    layout.run();
  }

  // clearOfKey frames the drawing above the view's key where the key would
  // lie over it, and leaves room enough to see it there.
  function clearOfKey() {
    const key = $('viewKey');
    if (key.hidden || cy.elements().empty()) return;
    const k = key.getBoundingClientRect();
    const g = $('graph').getBoundingClientRect();
    const b = cy.elements().renderedBoundingBox();
    const above = k.top - g.top;
    if (!k.height || above < 200 || b.y2 < above || b.x1 > k.right - g.left || b.x2 < k.left - g.left) return;
    const pad = 30;
    const shrink = Math.min(1, (above - 2 * pad) / b.h);
    cy.zoom({ level: cy.zoom() * shrink, renderedPosition: { x: g.width / 2, y: 0 } });
    const now = cy.elements().renderedBoundingBox();
    cy.panBy({ x: g.width / 2 - (now.x1 + now.x2) / 2, y: above / 2 - (now.y1 + now.y2) / 2 });
  }

  // ---- filling the window ----

  // footprint fills the window with what an asset controls, from the
  // controlled-assets lens, keeping the pinned assets; travelling goes on
  // from there.
  async function footprint(id) {
    if (state.inside) await leaveGroup();
    const note = $('fillNote');
    // the view's note (and, for hosting, its key) are over the drawing
    $('viewKey').hidden = false;
    const root = cy.getElementById(id);
    note.textContent = 'Finding what ' + (root.nonempty() ? root.data('label') : id) + ' controls…';
    let v;
    try {
      v = await api('footprint', { id, limit: room() });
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
    touch(r.id());
    await linkDrawn();
    state.fill = 'footprint';
    $('partyBox').hidden = true;
      $('addressBox').hidden = true;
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
    if (state.inside) await leaveGroup();
    const note = $('fillNote');
    $('viewKey').hidden = false;
    const root = cy.getElementById(id);
    note.textContent = 'Finding where ' + (root.nonempty() ? root.data('label') : id) + '\'s names are hosted…';
    let v;
    try {
      v = await api('infrastructure', { id, limit: room() });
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
      if (isStandIn(node.id())) node.addClass('virtual');
    });
    v.edges.forEach((e) => {
      const from = drawnID(e.from);
      const to = drawnID(e.to);
      const eid = hostingID(from, to, e.label);
      if (from !== to && cy.getElementById(eid).empty() && cy.getElementById(from).nonempty() &&
          cy.getElementById(to).nonempty()) {
        // a stored relation is drawn as stored, by its own label and direction; only a line of the view's
        // own (a network to the organization holding it) is derived
        cy.add({ group: 'edges', classes: e.derived ? 'derived' : 'hosting', data: { id: eid, source: from, target: to,
          label: e.label, title: e.title || '' } });
      }
    });
    // the addresses of each network that are not drawn, as a group to open
    const more = v.nodes.filter((n) => n.more > 0 && n.stored);
    more.forEach((n, i) => addGroup(drawnID(n.id), 'IPAddress', n.more, i, more.length));
    // names and addresses leave before what they lead to
    v.nodes.filter((n) => HOLDS.includes(n.layer)).forEach((n) => touch(drawnID(n.id)));
    touch(r.id());
    await linkDrawn();
    state.fill = 'infrastructure';
    $('addressBox').hidden = true;
    let text = 'Where ' + v.root.label + '\'s names are hosted: ' + v.nodes.length.toLocaleString() + ' assets';
    if (v.names > v.drawn_names) {
      text += ', for ' + v.drawn_names.toLocaleString() + ' of its ' + v.names.toLocaleString() + ' names, with every network they are in.' +
        (more.length ? ' Open a network\'s group for more of its addresses.' : '');
    }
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

  // addressFill fills the window with what is at a street address, from
  // the address lens: its position, the organizations listed at it (each
  // tied by a "listed at" line standing for the stored path, with who
  // listed it) and their websites. A shared address's organizations are
  // drawn, but not described.
  async function addressFill(id) {
    if (state.inside) await leaveGroup();
    const note = $('fillNote');
    $('viewKey').hidden = false;
    const root = cy.getElementById(id);
    note.textContent = 'Finding what is at ' + (root.nonempty() ? root.data('label') : id) + '…';
    let f;
    try {
      f = await api('address', { id });
    } catch (err) {
      note.textContent = '';
      throw err;
    }
    cy.remove(cy.nodes().filter((n) => !state.pinned.has(n.id()) && n.id() !== f.root.id));
    state.expansions.clear();
    const r = addNode(f.root);
    r.data('display', display(r.data()));
    f.nodes.forEach((n, i) => addNode(n, r, i, f.nodes.length));
    f.edges.forEach(addEdge);
    const rid = drawnID(f.root.id);
    f.listed.forEach((l) => {
      // a tie whose stored relations are drawn needs no line of the view's own
      if (l.drawn) return;
      const from = drawnID(l.org);
      const eid = 'at:' + from + ':' + rid;
      if (from !== rid && cy.getElementById(eid).empty() && cy.getElementById(from).nonempty()) {
        cy.add({ group: 'edges', classes: 'derived listedat', data: { id: eid, source: from, target: rid,
          label: l.principal ? 'its address' : 'listed at', sources: (l.sources || []).join(', '), via: l.via } });
      }
    });
    await linkDrawn();
    state.fill = 'address';
    $('partyBox').hidden = true;
    const v = f.view;
    let text = 'At ' + f.root.label + ': ' + v.total.toLocaleString() + ' organization' + (v.total === 1 ? '' : 's');
    if (v.shared) {
      text += '. A shared address: more than ' + v.shared_limit.toLocaleString() +
        ' organizations are tied to it, so none is taken as based there and their domains are not weighed';
    }
    if (v.truncated) text += ' (the first ' + v.organizations.length.toLocaleString() + ' are drawn)';
    if (v.position) {
      text += '. On the map at ' + v.position.latitude.toFixed(5) + ', ' + v.position.longitude.toFixed(5) +
        (v.position.sources && v.position.sources.length ? ' (' + v.position.sources.join(', ') + ')' : '');
    }
    note.textContent = text;
    renderAddressList(v);
    await focus(f.root.id, { keepLayout: true, noExpand: true });
    arrange();
    fetchOwners(f.nodes.map((n) => n.id));
    updateShown();
  }

  // renderAddressList lists the organizations at the address in the view's
  // key: who listed each, its identifiers, and its websites, a website a
  // place listing names marked as only a candidate. Clicking one selects it.
  function renderAddressList(v) {
    const list = $('addressList');
    list.replaceChildren();
    (v.organizations || []).forEach((o) => {
      const li = el('li', null, 'spotable');
      const head = el('span', o.name || o.id);
      if (o.principal) head.append(el('span', ' · its address', 'muted'));
      li.append(head);
      const facts = [];
      if (o.sources && o.sources.length) facts.push('listed by ' + o.sources.join(', '));
      (o.identifiers || []).forEach((i) => facts.push(i.type + ' ' + i.id));
      (o.websites || []).forEach((w) => facts.push(w.host + (w.page ? ' (listed; a candidate only)' : '')));
      if (facts.length) li.append(el('div', facts.join(' · '), 'muted'));
      li.title = 'Click to select ' + (o.name || o.id);
      li.addEventListener('click', () => {
        const n = cy.getElementById(drawnID(o.id));
        if (n.nonempty()) select(n.id());
      });
      list.append(li);
    });
    if (!(v.organizations || []).length) list.append(el('li', 'No organization is listed at this address yet', 'empty'));
    $('addressBox').hidden = false;
  }

  function partyColor(party) {
    if (!state.partyColors.has(party)) {
      state.partyColors.set(party, OWNER_COLORS[(state.partyColors.size + 3) % OWNER_COLORS.length]);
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
      li.append(sw, el('span', party), el('span', n.toLocaleString(), 'count'));
      li.dataset.spot = 'party:' + party;
      li.classList.add('spotable');
      li.title = party + ' hosts ' + n.toLocaleString() + (n === 1 ? ' name' : ' names') + '. Click to light what is drawn of it and dim the rest; click again to clear';
      li.addEventListener('click', () => spotlight('party:' + party, 'Hosted by ' + party, () => {
        const hosted = cy.nodes().filter((x) => x.data('party') === party);
        return { main: hosted.union(hosted.edgesWith(hosted)), near: hosted.connectedEdges() };
      }));
      list.append(li);
    });
    $('partyBox').hidden = Object.keys(parties).length === 0;
    markSpotLegend();
  }

  // ---- spotlight ----

  // spotlight lights what collect names (main, with near drawn half bright)
  // and dims everything else, until it is cleared: by clicking the same
  // thing again, the bar's Clear, a click on empty space or Esc. collect is
  // asked again whenever the drawing changes, so what is brought in later
  // is lit or dimmed as well. keep leaves a spotlight already on unchanged.
  function spotlight(key, label, collect, keep) {
    if (state.spot && state.spot.key === key) {
      if (!keep) clearSpot();
      return;
    }
    state.spot = { key, label, collect };
    applySpot();
  }

  function applySpot() {
    const spot = state.spot;
    cy.batch(() => {
      cy.elements().removeClass('spot spotnear spotdim');
      if (!spot) return;
      const got = spot.collect() || {};
      let main = got.main || cy.collection();
      main = main.union(main.edges().connectedNodes());
      let near = (got.near || cy.collection()).difference(main);
      near = near.union(near.edges().connectedNodes().difference(main));
      if (main.empty()) return;
      main.addClass('spot');
      near.addClass('spotnear');
      cy.elements().difference(main).difference(near).addClass('spotdim');
    });
    if (spot && cy.elements('.spot').empty()) {
      state.spot = null;
    }
    const bar = $('spotBar');
    bar.hidden = !state.spot;
    if (state.spot) {
      $('spotLabel').textContent = state.spot.label;
    }
    markSpotLegend();
    schedule3D();
  }

  function clearSpot() {
    if (!state.spot) return;
    state.spot = null;
    applySpot();
  }

  // markSpotLegend marks the legend entry or path that is lit.
  function markSpotLegend() {
    const key = state.spot ? state.spot.key : '';
    document.querySelectorAll('[data-spot]').forEach((x) => x.classList.toggle('lit', x.dataset.spot === key));
  }

  // findingSpot is what lights a finding: it, the signal lines to it and the
  // relations they rest on.
  function findingParts(family, f, nid) {
    let c = cy.getElementById(nid);
    c = c.union(c.connectedEdges('.sig-' + family));
    (f.edges || []).forEach((ed) => { c = c.union(cy.getElementById(edgeID(ed.id))); });
    (f.nodes || []).forEach((n) => { c = c.union(cy.getElementById(n.id)); });
    return c;
  }

  function spotFinding(family, f, nid, keep) {
    spotlight('finding:' + family + ':' + nid, 'Signals to ' + (f.name || nid),
      () => ({ main: findingParts(family, f, nid) }), keep);
  }

  // spotDecision lights every finding of a family given one decision.
  function spotDecision(family, decision, label) {
    spotlight('decision:' + family + ':' + decision, label, () => {
      let c = cy.collection();
      state.findings.forEach((list, nid) => list.forEach((x) => {
        if (x.family === family && x.f.decision === decision) c = c.union(findingParts(family, x.f, nid));
      }));
      return { main: c };
    });
  }

  function spotFamily(family, label) {
    spotlight('family:' + family, label, () => {
      let c = cy.collection();
      state.findings.forEach((list, nid) => list.forEach((x) => {
        if (x.family === family) c = c.union(findingParts(family, x.f, nid));
      }));
      return { main: c };
    });
  }

  function spotPath(index, keep) {
    const v = state.attack;
    if (!v || !v.paths[index]) return;
    spotlight('path:' + index, 'Attack path ' + (index + 1) + ': ' + v.paths[index].summary,
      () => ({ main: cy.edges('.attack').filter((e) => e.data('path') === index) }), keep);
  }

  // forceLayout arranges a large drawing by its relations, from where its
  // assets are.
  function forceLayout() {
    const nodes = cy.nodes().toArray();
    const index = new Map(nodes.map((n, i) => [n.id(), i]));
    const links = cy.edges().toArray().map((e) => [index.get(e.data('source')), index.get(e.data('target'))]).filter(([a, b]) => a !== b);
    const placed = window.AmassForce.positions(nodes.map((n) => n.position()), links, 70 * LONGER);
    return { name: 'preset', positions: (n) => placed[index.get(n.id())] };
  }

  // layersLayout places each asset in its layer's row, the subject on top. A
  // layer of many goes on in rows closer together, so a domain of hundreds
  // of names is a block to look at and not a line too long to read.
  function layersLayout() {
    const order = state.layers.length ? state.layers : Object.keys(LAYER_NAMES);
    const rows = new Map();
    cy.nodes().forEach((n) => {
      let i = order.indexOf(n.data('layer') || TYPE_LAYERS[n.data('type')]);
      if (i < 0) i = order.length;
      if (!rows.has(i)) rows.set(i, []);
      rows.get(i).push(n);
    });
    const positions = {};
    const across = Math.max(12, Math.ceil(2 * Math.sqrt(cy.nodes().length)));
    let y = 0;
    [...rows.entries()].sort(([a], [b]) => a - b).forEach(([, nodes]) => {
      nodes.sort((a, b) => String(a.data('party') || '').localeCompare(String(b.data('party') || '')) ||
        String(a.data('label')).localeCompare(String(b.data('label'))));
      const lines = Math.ceil(nodes.length / across);
      nodes.forEach((n, j) => {
        const line = Math.floor(j / across);
        const on = line < lines - 1 ? across : nodes.length - line * across;
        positions[n.id()] = { x: ((j % across) - (on - 1) / 2) * 120, y: y + line * 70 };
      });
      y += (lines - 1) * 70 + 140;
    });
    return { name: 'preset', positions: (n) => positions[n.id()] };
  }

  // ownersLayout gathers each owner's assets around it, an island per owner,
  // the largest first; assets with no owner known gather on their own.
  function ownersLayout() {
    const islands = new Map();
    const keyOf = (n) => {
      if (n.hasClass('group')) {
        const w = ownerOf(n.data('of'));
        return w && w.id ? w.id : 'none';
      }
      const w = ownerOf(n.id());
      if (w && w.id) return w.id;
      return w && w.standIn ? 'standin' : 'none';
    };
    cy.nodes().forEach((n) => {
      const k = keyOf(n);
      if (!islands.has(k)) islands.set(k, []);
      islands.get(k).push(n);
    });
    const golden = Math.PI * (3 - Math.sqrt(5));
    const step = 46;
    const list = [...islands.entries()].sort((a, b) => b[1].length - a[1].length);
    const radius = (count) => step * Math.sqrt(count) + step;
    const total = list.reduce((sum, [, ns]) => sum + Math.pow(2 * radius(ns.length), 2), 0);
    const width = Math.max(600, Math.sqrt(total) * 1.25);
    const positions = {};
    let x = 0;
    let y = 0;
    let rowHeight = 0;
    list.forEach(([key, nodes]) => {
      const r = radius(nodes.length);
      if (x > 0 && x + 2 * r > width) {
        x = 0;
        y += rowHeight + step;
        rowHeight = 0;
      }
      const cx = x + r;
      const cy0 = y + r;
      // the owner, when drawn, in the middle of its island
      const middle = nodes.find((n) => n.id() === key);
      let i = 0;
      if (middle) positions[middle.id()] = { x: cx, y: cy0 };
      nodes.filter((n) => n !== middle).sort((a, b) => String(a.data('type')).localeCompare(String(b.data('type'))))
        .forEach((n) => {
          const d = step * Math.sqrt(i + (middle ? 1 : 0.5));
          positions[n.id()] = { x: cx + d * Math.cos(i * golden), y: cy0 + d * Math.sin(i * golden) };
          i++;
        });
      x += 2 * r + step;
      rowHeight = Math.max(rowHeight, 2 * r);
    });
    return { name: 'preset', positions: (n) => positions[n.id()] };
  }

  // ---- time and scope ----

  // timeLimit turns a choice (days back, or a date) into a time, or 0.
  function timeLimit(choice, dateInput) {
    if (!choice) return 0;
    if (choice === 'date') {
      const v = $(dateInput).value;
      return v ? new Date(v + 'T00:00:00').getTime() : 0;
    }
    return Date.now() - Number(choice) * 86400000;
  }

  function applyTimeTo(n) {
    if (n.hasClass('group')) return;
    const newT = timeLimit(state.newSince, 'newDate');
    const staleT = timeLimit(state.staleSince, 'staleDate');
    const created = n.data('created') ? Date.parse(n.data('created')) : NaN;
    const seen = n.data('seen') ? Date.parse(n.data('seen')) : NaN;
    n.toggleClass('newer', !!newT && created >= newT);
    n.toggleClass('stale', !!staleT && seen < staleT);
  }

  // applyTime marks the whole drawing, and says how much it marked.
  function applyTime() {
    cy.nodes().forEach(applyTimeTo);
    const parts = [];
    schedule3D();
    if (state.newSince) parts.push(cy.nodes('.newer').length.toLocaleString() + ' new');
    if (state.staleSince) parts.push(cy.nodes('.stale').length.toLocaleString() + ' not seen since');
    const undated = cy.nodes().not('.group').filter((n) => !n.data('created')).length;
    if (parts.length && undated) parts.push(undated.toLocaleString() + ' without dates (drawn by an overlay)');
    $('timeNote').textContent = parts.join(' · ');
  }

  // applyScope dims what the focus's organization does not own.
  function applyScope() {
    cy.nodes('.outscope').removeClass('outscope');
    if (!state.scopeDim || !state.focus) return;
    const f = cy.getElementById(state.focus);
    const w = ownerOf(state.focus);
    const org = f.nonempty() && f.data('type') === 'Organization' ? state.focus : (w && w.id) || '';
    if (!org) return;
    cy.nodes().forEach((n) => {
      if (n.id() === org) return;
      const id = n.hasClass('group') ? n.data('of') : n.id();
      const o = ownerOf(id);
      n.toggleClass('outscope', !(o && o.id === org));
    });
  }

  // ---- proposals ----

  // overlayProposals draws the proposals awaiting a decision: an amber
  // dashed line joining the assets each is about (a loop when it is about
  // one).
  async function overlayProposals() {
    if (state.inside) await leaveGroup();
    clearProposals();
    const note = $('proposalNote');
    note.textContent = 'Reading the proposals…';
    let v;
    try {
      v = await api('proposals', {});
    } catch (err) {
      note.textContent = String(err.message || err);
      return;
    }
    if (!state.overlays.has('proposals')) return;
    state.proposalsView = v;
    const anchor = cy.getElementById(state.focus);
    const ids = [];
    v.proposals.forEach((p, i) => { ids.push(...drawProposal(p, anchor, i, v.proposals.length)); });
    makeRoom();
    fetchOwners(ids);
    note.textContent = v.total ? v.total.toLocaleString() + ' awaiting a decision' +
      (v.truncated ? ' (the first ' + v.proposals.length + ' drawn)' : '') : 'No proposals are awaiting a decision.';
    updateShown();
    renderProposalList();
  }

  // drawProposal draws one proposal, the index-th of count around an asset,
  // and gives the IDs of the assets that were not drawn before.
  function drawProposal(p, anchor, index, count) {
    const ids = [];
    const nodes = p.assets.map((a, k) => {
      const fresh = cy.getElementById(a.id).empty();
      const n = addNode(a, k === 0 ? anchor : cy.getElementById(p.assets[0].id), k === 0 ? index : k, k === 0 ?
        count : p.assets.length);
      if (fresh) {
        n.data('overlay', 'proposals');
        ids.push(a.id);
      }
      return n;
    });
    if (!nodes.length) return ids;
    const ends = nodes.length === 1 ? [nodes[0], nodes[0]] : [nodes[0], nodes[1]];
    const eid = 'prop:' + p.id;
    if (cy.getElementById(eid).empty()) {
      cy.add({ group: 'edges', classes: 'proposal', data: { id: eid, source: ends[0].id(), target: ends[1].id(),
        label: p.kind, overlay: 'proposals' } });
    }
    // a proposal about more than two assets joins the rest to the first
    nodes.slice(2).forEach((n, k) => {
      const more = eid + ':' + (k + 2);
      if (cy.getElementById(more).empty()) {
        cy.add({ group: 'edges', classes: 'proposal', data: { id: more, source: nodes[0].id(), target: n.id(),
          label: p.kind, overlay: 'proposals' } });
      }
      state.proposalEdges.set(more, p);
    });
    state.proposalEdges.set(eid, p);
    return ids;
  }

  // focusProposal opens the graph at the asset a proposal asks about, for a
  // page that lists proposals: the asset is selected, and the others it is
  // about are drawn around it with the proposal's line. One decided in the
  // meantime is not drawn, and the asset is still shown.
  async function focusProposal(id, asset) {
    const v = await api('proposals', {}).catch(() => ({ proposals: [] }));
    const p = v.proposals.find((x) => x.id === id);
    await focus(p && p.about ? p.about : asset, { keepLayout: true });
    if (p) fetchOwners(drawProposal(p, cy.getElementById(state.focus), 0, 1));
    arrange();
    updateShown();
  }

  // ---- what a finding rests on ----

  // showEvidence draws the stored assets a finding of a report rests on, and
  // what leads to them from the domain or organization it was found for. The
  // evidence is lit, and the rest dimmed.
  async function showEvidence(root, paths, title, of) {
    await focus(root, { noExpand: true, noOverlay: true, keepLayout: true, noSelect: true });
    const v = await api('evidence', { root, paths });
    v.nodes.forEach((n, i) => addNode(n, cy.getElementById(root), i, v.nodes.length));
    v.edges.forEach(addEdge);
    await linkDrawn();
    fetchOwners(v.nodes.map((n) => n.id));
    state.evidence = { root, paths, title, of };
    arrange();
    updateShown();
    spotlight('evidence', title, () => {
      let lit = cy.collection();
      v.lit.forEach((id) => { lit = lit.union(cy.getElementById(id)); });
      return { main: lit.union(lit.edgesWith(lit)), near: cy.collection() };
    }, true);
    renderEvidence(v);
    saveHash();
  }

  // renderEvidence says in the details which finding is shown, and lists
  // what it rests on
  function renderEvidence(v) {
    const { title, of } = state.evidence;
    const box = $('details');
    const lit = v.nodes.filter((n) => v.lit.includes(n.id));
    const ul = el('ul', null, 'evidence');
    lit.forEach((n) => {
      const li = el('li');
      li.append(endLink(n.id, n.label, n.type), el('span', ' ' + n.type, 'muted'));
      ul.append(li);
    });
    box.replaceChildren(el('h2', title), el('div', 'Found at ' + (of || 'the focus') + '. It rests on ' + (lit.length === 1 ? 'this stored asset' :
      'these ' + lit.length.toLocaleString() + ' stored assets') + ', lit in the drawing:', 'muted'), ul);
    if (of) box.append(reportLink('Back to the findings', of));
  }

  // reportLink leads to the findings of a domain or an organization
  function reportLink(text, of) {
    const p = el('p');
    const a = el('a', text);
    a.href = base + '#/reports/findings/' + encodeURIComponent(of);
    // the report is a page beside this one
    a.target = '_top';
    p.append(a);
    return p;
  }

  // problemsBlock lists the problems the findings report holds of an asset.
  // Looking for them reads every report of its domain, so it waits to be
  // asked when they were not read lately.
  function problemsBlock(a) {
    const box = el('div', null, 'problems');
    const read = async (look) => {
      const v = await api('asset_findings', { id: a.id, read: look ? 'true' : '' }, true);
      if (!v.read) {
        if (!v.subject) return;
        const b = el('button', 'Look for problems here');
        b.type = 'button';
        b.title = 'Reads every report of ' + v.subject.label + ', which takes a while for a large one';
        b.addEventListener('click', () => {
          b.disabled = true;
          b.textContent = 'Looking…';
          read(true).catch((err) => box.replaceChildren(el('p', String(err.message || err), 'error')));
        });
        box.replaceChildren(b);
        return;
      }
      box.replaceChildren(el('h3', 'Problems found here'));
      if (!v.findings.length) {
        box.append(el('p', 'None.', 'muted'));
        return;
      }
      v.findings.forEach((f) => {
        const row = el('div', null, 'problem');
        const name = el('div');
        name.append(el('span', f.severity[0].toUpperCase() + f.severity.slice(1), 'sev ' + f.severity), el('strong', ' ' + f.title));
        if (f.vulnerabilities) name.append(el('span', ' ' + f.vulnerabilities.toLocaleString() + (f.vulnerabilities === 1 ? ' vulnerability' : ' vulnerabilities'), 'muted'));
        row.append(name);
        if (f.detail) row.append(el('div', f.detail, 'muted'));
        if (f.fix) row.append(el('div', 'What fixes it: ' + f.fix));
        box.append(row);
      });
      box.append(reportLink('All findings of ' + v.subject.label, v.subject.label));
    };
    read(false).catch(() => {});
    return box;
  }

  function clearProposals() {
    cy.remove(cy.elements().filter((x) => x.data('overlay') === 'proposals' && x.id() !== state.focus &&
      !state.pinned.has(x.id())));
    cy.remove(cy.edges('.proposal'));
    state.proposalEdges.clear();
    state.proposalsView = null;
    $('proposalNote').textContent = '';
    updateShown();
    renderProposalList();
  }

  // ---- review: deciding proposals ----

  const NAME_KIND = /^nk-/;

  // renderProposalList lists the proposals the overlay drew, the most
  // pressing first, each with why it is placed there and a link to its
  // details; a kind can be chosen to list only that kind. Where the link
  // may decide, each can be ticked and the ticked decided together.
  function renderProposalList() {
    const v = state.proposalsView;
    const box = $('reviewBox');
    box.hidden = !v || !v.proposals.length;
    if (box.hidden) return;
    const can = !!(state.review && state.review.can_decide);
    const kinds = $('proposalKind');
    const keep = state.reviewKind;
    kinds.replaceChildren(el('option', 'Every kind (' + v.proposals.length.toLocaleString() + ')'));
    kinds.firstChild.value = '';
    Object.entries(v.kinds || {}).sort((a, b) => b[1] - a[1]).forEach(([k, n]) => {
      const o = el('option', window.AmassApp.asks(k) + ' (' + n.toLocaleString() + ')');
      o.value = k;
      kinds.append(o);
    });
    kinds.value = keep;
    const list = $('proposalList');
    list.replaceChildren();
    shownProposals().forEach((p) => {
      const li = el('li');
      li.dataset.proposal = p.id;
      if (p.id === state.reviewAt) li.classList.add('current');
      if (can) {
        const tick = el('input');
        tick.type = 'checkbox';
        tick.checked = state.ticked.has(p.id);
        tick.title = 'Tick to decide it with the others ticked';
        tick.addEventListener('change', () => {
          if (tick.checked) state.ticked.add(p.id); else state.ticked.delete(p.id);
          renderReviewActions();
        });
        li.append(tick);
      }
      const b = el('button', null, 'link');
      b.type = 'button';
      // the server lists them the most pressing first: the place is the
      // proposal's rank among them all, whatever kind is shown
      b.append(el('span', (v.proposals.indexOf(p) + 1).toLocaleString() + '.', 'rank'),
        el('span', window.AmassApp.asks(p.kind), 'badge kindbadge'), document.createTextNode(' ' + askedOf(p)));
      if (p.advice) {
        b.append(el('span', 'classifier: ' + p.advice.kind + ' ' + p.advice.confidence, 'advice'));
      }
      b.title = 'Show it in the graph, with why it is asked';
      b.addEventListener('click', () => { reviewMove(p.id); showProposal(p.id); });
      li.append(b);
      if (p.reason) li.append(el('span', p.reason, 'why'));
      list.append(li);
    });
    $('reviewReason').hidden = can;
    $('reviewReason').textContent = can ? '' : (state.review && state.review.reason) ||
      'Decide through your assistant, which gives you an approval link to confirm, or with amass review.';
    renderReviewActions();
    renderNamesBox();
  }

  // renderNamesBox shows how far the name classifier is (whether a name in
  // a person's field is a person's or an organization's) and what it can do
  // with the name proposals waiting: train it, tick its answers to approve
  // them yourself, or, where the configuration lets it, have it decide.
  function renderNamesBox() {
    const names = state.review && state.review.names;
    const can = !!(state.review && state.review.can_decide);
    const v = state.proposalsView;
    const box = $('namesBox');
    const waiting = v ? v.proposals.filter((p) => NAME_KIND.test(p.id)).length : 0;
    box.hidden = !names || (!waiting && !names.model);
    if (box.hidden) return;
    const sure = v ? v.proposals.filter((p) => p.advice).length : 0;
    let text = 'Name classifier: ';
    if (names.model) {
      text += names.model + ', from ' + names.people.toLocaleString() + ' decisions. ' + (waiting ?
        'It is sure of ' + sure.toLocaleString() + ' of the ' + waiting.toLocaleString() + ' name proposals waiting' +
        (names.applies ? '.' : ', as advice only (options.ai.classifier_applies lets it decide).') :
        'No name proposals are waiting.');
    } else {
      text += 'not trained: ' + Math.min(names.people, names.needed) + ' of the ' + names.needed +
        ' decisions on name proposals it needs. Decide some as a person or an organization' +
        (names.people >= names.needed ? ', then train it.' : '.');
    }
    $('namesStatus').textContent = text;
    $('trainNames').hidden = !can || names.people < names.needed;
    $('trainNames').textContent = names.model ? 'Train it again' : 'Train it';
    $('tickAdvice').hidden = !can || !sure;
    $('tickAdvice').textContent = 'Tick its ' + sure.toLocaleString() + ' answers';
    $('classifyNames').hidden = !can || !sure || !names.applies;
    $('classifyNames').textContent = 'Let it decide ' + sure.toLocaleString() + '…';
  }

  async function refreshReview() {
    try {
      state.review = await api('review', {}, true);
    } catch (err) {
      return;
    }
    renderProposalList();
  }

  async function trainNames() {
    const box = $('details');
    box.replaceChildren(el('h2', 'Training the name classifier…'));
    busy('Training…', true);
    let out;
    try {
      out = await apiPost('train', {});
    } catch (err) {
      box.replaceChildren(el('h2', 'Not trained'), el('p', String(err.message || err), 'error'));
      return;
    } finally {
      busy('Training…', false);
    }
    box.replaceChildren(el('h2', 'Name classifier trained'), el('p', out.text),
      el('p', 'Its answers are shown on the name proposals waiting, and the engine uses it from the next run.',
        'hint'));
    if (state.overlays.has('proposals')) await overlayProposals();
    await refreshReview();
  }

  // classifyNames asks first, listing what the classifier would decide,
  // then has it decide them.
  function classifyNames() {
    const v = state.proposalsView;
    const sure = v ? v.proposals.filter((p) => p.advice) : [];
    const box = $('details');
    box.replaceChildren(el('h2', 'Let the name classifier decide ' + sure.length.toLocaleString() + ' names?'),
      el('p', 'Each is approved as the classifier answers, recorded as its decision (never as one of yours to ' +
        'learn from), and can be retracted with amass review. Nothing is decided until you press Confirm.', 'hint'));
    const ul = el('ul', null, 'results');
    sure.forEach((p) => ul.append(el('li', p.advice.name + ': ' + p.advice.kind + ' (' + p.advice.confidence + ')')));
    box.append(ul);
    const confirm = el('button', 'Confirm', 'primary');
    confirm.type = 'button';
    const cancel = el('button', 'Cancel');
    cancel.type = 'button';
    cancel.addEventListener('click', () => box.replaceChildren(el('p', 'Nothing was decided.', 'hint')));
    confirm.addEventListener('click', async () => {
      confirm.disabled = true;
      cancel.disabled = true;
      busy('Deciding…', true);
      let ans;
      try {
        ans = await apiPost('classify_names', {});
      } catch (err) {
        showError(err);
        return;
      } finally {
        busy('Deciding…', false);
      }
      await showDecided(ans, 'The classifier decided');
    });
    const actions = el('div', null, 'actions');
    actions.append(confirm, cancel);
    box.append(actions);
  }

  // askedOf is what a proposal asks, in one line
  const askedOf = (p) => p.question || p.heading;

  function shownProposals() {
    const v = state.proposalsView;
    if (!v) return [];
    return v.proposals.filter((p) => !state.reviewKind || p.kind === state.reviewKind);
  }

  function renderReviewActions() {
    const can = !!(state.review && state.review.can_decide);
    $('reviewActions').hidden = !can;
    const n = [...state.ticked].filter((id) => proposalByID(id)).length;
    $('batchApprove').disabled = n === 0;
    $('batchReject').disabled = n === 0;
    $('batchApprove').textContent = 'Approve ' + (n ? n.toLocaleString() + ' ' : '') + 'ticked…';
    $('batchReject').textContent = 'Reject ' + (n ? n.toLocaleString() + ' ' : '') + 'ticked…';
  }

  function proposalByID(id) {
    return state.proposalsView ? state.proposalsView.proposals.find((p) => p.id === id) : null;
  }

  // showProposal selects a proposal's line, brings it into view and shows
  // it in full.
  function showProposal(id) {
    const edge = cy.getElementById('prop:' + id);
    if (edge.empty()) return Promise.resolve();
    cy.elements(':selected').unselect();
    edge.select();
    if (state.dims !== 3) cy.animate({ center: { eles: edge.connectedNodes() } }, { duration: 300 });
    return selectEdge(edge).catch(showError);
  }

  // decisionControls are a proposal's Approve and Reject, with what a name
  // proposal or a merge also asks.
  function decisionControls(p, d) {
    const wrap = el('div', null, 'decide');
    wrap.dataset.proposal = p.id;
    if (d.plain && d.plain.answers) {
      wrap.append(...relating(d));
      return wrap;
    }
    wrap.append(el('h3', 'Decide'));
    let as = null;
    let name = null;
    let only = null;
    if (NAME_KIND.test(p.id)) {
      const row = el('label', null, 'row');
      as = el('select');
      [['', 'Approving: is the name a person or an organization?'], ['person', 'A person'],
        ['organization', 'An organization']].forEach(([v, t]) => {
        const o = el('option', t);
        o.value = v;
        as.append(o);
      });
      row.append(as);
      wrap.append(row);
      const nameRow = el('label', null, 'row');
      name = el('input');
      name.type = 'text';
      name.maxLength = 200;
      name.placeholder = 'How the person\'s full name is written (only if the rules cannot split it)';
      nameRow.append(name);
      nameRow.hidden = true;
      as.addEventListener('change', () => { nameRow.hidden = as.value !== 'person'; });
      wrap.append(nameRow);
      if (p.advice) {
        as.value = p.advice.kind;
        nameRow.hidden = as.value !== 'person';
        wrap.insertBefore(el('p', 'The name classifier answers ' + p.advice.kind + ' (' + p.advice.confidence +
          '), learned from your decisions.', 'hint'), row);
      }
    }
    if (NAME_KIND.test(p.id)) {
      const row = el('label', null, 'row');
      only = el('input');
      only.type = 'checkbox';
      row.append(only, document.createTextNode(' Only this proposal, not the others of the same name'));
      wrap.append(row);
    }
    const actions = el('div', null, 'actions');
    const go = (decision) => {
      const d = { id: p.id, decision };
      if (as && decision === 'approve') d.as = as.value;
      if (name && decision === 'approve' && as.value === 'person' && name.value.trim()) d.name = name.value.trim();
      if (only && only.checked) d.only = true;
      confirmDecisions([d]).catch(showError);
    };
    const approve = el('button', 'Approve…', 'primary');
    approve.type = 'button';
    approve.addEventListener('click', () => go('approve'));
    const reject = el('button', 'Reject…');
    reject.type = 'button';
    reject.addEventListener('click', () => go('reject'));
    actions.append(approve);
    if (p.unit) {
      const another = el('button', 'Another organization…');
      another.type = 'button';
      another.addEventListener('click', () => confirmDecisions([{ id: p.id, decision: 'approve', another: true }]).catch(showError));
      actions.append(another);
    }
    actions.append(reject);
    wrap.append(actions);
    return wrap;
  }

  // organizations finds the stored organizations with a text in their names,
  // and ORGS is what a question about two of them needs to ask of another.
  const organizations = (text) => api('search', { q: text, types: ['Organization'] }, true);
  const ORGS = { find: organizations, read: (id) => api('proposal', { id }, true) };

  // relating is the choice of how two organizations relate, and what goes on
  // with it.
  function relating(d) {
    const next = el('button', 'Continue…', 'primary');
    next.type = 'button';
    const { fit } = window.AmassApp;
    const form = fit.answers(d, (a) => { next.disabled = !a; }, /^pair-/.test(d.id) ? {} : ORGS);
    next.addEventListener('click', () => confirmDecisions([fit.decisionOf(d.id, form.chosen())]).catch(showError));
    const actions = el('div', null, 'actions');
    actions.append(next);
    return [el('h3', 'How do they relate?'), form.node, actions];
  }

  // askFit shows a question about how two organizations relate, one that
  // waits or one the user asks.
  async function askFit(id) {
    const box = $('details');
    box.replaceChildren(el('p', 'Reading…', 'hint'));
    const d = await api('proposal', { id }, true);
    // the server says which of the two the question is about, as its answers do
    box.replaceChildren(el('h2', d.plain ? d.plain.asks : id), el('p', d.plain ? d.plain.means : ''));
    if (state.review && state.review.can_decide) box.append(...relating(d));
    else box.append(window.AmassApp.why(d));
  }

  // relatedBlock is an organization's other names and related
  // organizations, and the way to relate it to another.
  function relatedBlock(d) {
    const { fit } = window.AmassApp;
    const draw = async (ids, limit) => {
      const { left } = await bringAssets(ids, limit);
      if (left) $('details').append(el('p', left.toLocaleString() + ' more are not drawn.', 'hint'));
    };
    const a = d.asset;
    const relate = () => {
      const box = $('details');
      box.replaceChildren(el('h2', 'Relate ' + a.label + ' to another organization'),
        fit.pick('Which organization?', async (text) => (await organizations(text)).filter((o) => o.id !== a.id),
          (o) => askFit('pair-' + a.id + '-' + o.id).catch(showError)));
      box.querySelector('#otherOrg').focus();
    };
    return fit.related(d, { open: (id) => showAsset(id).catch(showError), bring: (ids) => draw(ids, PAGE).catch(showError),
      asked: (id) => askFit(id).catch(showError), relate: state.review && state.review.can_decide ? relate : null });
  }

  // confirmDecisions asks, in the details, what the approval page asks: each
  // decision's question and what it does, with the full record under them,
  // then Confirm. A name approved without
  // saying whether it is a person or an organization asks that first.
  async function confirmDecisions(decisions) {
    const box = $('details');
    const n = decisions.length;
    box.replaceChildren(el('h2', n === 1 ? 'Confirm the decision' : 'Confirm ' + n.toLocaleString() + ' decisions'),
      el('p', 'Nothing is decided until you press Confirm.', 'hint'));
    const items = decisions.map((d) => ({ d, ok: false }));
    const confirm = el('button', 'Confirm', 'primary');
    confirm.type = 'button';
    confirm.disabled = true;
    const update = () => {
      const ready = items.filter((x) => x.ok).length;
      confirm.disabled = ready === 0;
      confirm.textContent = ready === items.length ? 'Confirm' : 'Confirm ' + ready + ' of ' + items.length;
    };
    const list = el('div', null, 'confirms');
    box.append(list);
    for (const x of items) {
      const p = proposalByID(x.d.id);
      const card = el('div', null, 'confirm');
      const pair = p ? p.kind === 'org_fit' : !!x.d.as;
      const says = x.d.decision === 'approve' ? 'Approve: ' : 'Reject: ';
      if (p || !pair) card.append(el('h3', pair ? askedOf(p) : says + (p ? askedOf(p) : x.d.id)));
      const msg = el('p', 'Reading the question…');
      const full = window.AmassApp.record('');
      full.hidden = true;
      const place = el('div');
      let choice = null;
      const ask = async () => {
        x.ok = false;
        update();
        try {
          const does = await api('proposal', { id: x.d.id }, true);
          const { fit } = window.AmassApp;
          if (!choice && fit.placing(does, x.d)) {
            // which organization a unit is a part of
            choice = fit.parents(does, organizations, () => ask());
            place.append(choice.node);
            if (x.d.another) {
              choice.another();
              return;
            }
          }
          if (choice) {
            const p = choice.chosen();
            msg.textContent = fit.parentEffect(does, p, choice.best, false);
            if (!p) return;
            x.d.under = p.under;
          } else {
            msg.textContent = x.d.does || window.AmassApp.effect(does, x.d.decision, x.d.as);
          }
          const c = await api('confirm', { id: x.d.id, decision: x.d.decision, as: x.d.as, name: x.d.name,
            under: x.d.under, only: x.d.only ? 'true' : '' }, true);
          full.querySelector('pre').textContent = c.message;
          full.hidden = false;
          msg.classList.remove('error');
          x.ok = true;
        } catch (err) {
          msg.textContent = String(err.message || err) + ' This one will not be decided.';
          msg.classList.add('error');
          full.hidden = true;
        }
        update();
      };
      if (x.d.decision === 'approve' && NAME_KIND.test(x.d.id) && !x.d.as) {
        const as = el('select');
        [['', 'Is the name a person or an organization?'], ['person', 'A person'],
          ['organization', 'An organization']].forEach(([v, t]) => {
          const o = el('option', t);
          o.value = v;
          as.append(o);
        });
        as.addEventListener('change', () => {
          x.d.as = as.value;
          if (as.value) ask(); else { x.ok = false; msg.textContent = 'Choose first.'; update(); }
        });
        msg.textContent = 'Choose whether the name is a person or an organization.';
        card.append(as);
      } else if (x.d.decision === 'approve' && pair && !x.d.as) {
        // approved with others: each needs its answer
        msg.textContent = 'Choose how the two relate.';
        const choices = el('div');
        card.append(choices);
        api('proposal', { id: x.d.id }, true).then((d) => {
          choices.append(window.AmassApp.fit.answers(d, (a) => {
            if (!a) return;
            x.d = window.AmassApp.fit.decisionOf(x.d.id, a);
            ask();
          }, ORGS).node);
        }, (err) => { msg.textContent = err.message; });
      } else {
        ask();
      }
      card.append(place, msg, full);
      list.append(card);
    }
    const cancel = el('button', 'Cancel');
    cancel.type = 'button';
    cancel.addEventListener('click', () => box.replaceChildren(el('p', 'Nothing was decided.', 'hint')));
    confirm.addEventListener('click', () => {
      const ready = items.filter((x) => x.ok).map((x) => x.d);
      confirm.disabled = true;
      cancel.disabled = true;
      decide(ready).catch(showError);
    });
    const you = el('label', 'Your name ', 'row');
    const mine = el('input');
    mine.type = 'text';
    mine.maxLength = 60;
    mine.value = window.AmassApp.reviewer();
    mine.placeholder = 'Optional: recorded with the decision';
    mine.addEventListener('input', () => window.AmassApp.reviewer(mine.value));
    you.append(mine);
    const actions = el('div', null, 'actions');
    actions.append(confirm, cancel);
    box.append(you, actions);
  }

  // decide carries out the confirmed decisions, shows what became of each,
  // and draws what they changed.
  async function decide(decisions) {
    const box = $('details');
    box.replaceChildren(el('h2', 'Deciding…'));
    busy('Deciding…', true);
    let ans;
    try {
      ans = await apiPost('decide', { decisions: decisions.map(window.AmassApp.fit.posted), reviewer: window.AmassApp.reviewer() || undefined });
    } finally {
      busy('Deciding…', false);
    }
    await showDecided(ans, 'Decided');
  }

  // showDecided shows what became of each decision and draws what they
  // changed.
  async function showDecided(ans, title) {
    const box = $('details');
    const ok = ans.results.filter((r) => r.ok).length;
    box.replaceChildren(el('h2', ok === ans.results.length ? title : title + ': ' + ok + ' of ' + ans.results.length));
    const ul = el('ul', null, 'results');
    const named = (id) => (proposalByID(id) ? askedOf(proposalByID(id)) : id);
    ans.results.forEach((r) => {
      const li = el('li', null, r.ok ? 'ok' : 'failed');
      const did = r.ok ? (r.decision === 'approve' ? '✓ Approved: ' : '✓ Rejected: ') :
        (r.decision === 'approve' ? '✗ Not approved: ' : '✗ Not rejected: ');
      const asked = proposalByID(r.id);
      const pair = /^pair-/.test(r.id) || (asked && asked.kind === 'org_fit');
      li.append(el('strong', pair ? (r.ok ? '✓ Recorded' : '✗ Not recorded') + (asked ? ': ' + askedOf(asked) : '') : did + named(r.id)));
      if (!r.ok) li.append(el('div', r.error));
      else if (r.text) li.append(window.AmassApp.record(r.text));
      ul.append(li);
    });
    box.append(ul);
    const others = (ans.decided || []).filter((id) => !ans.results.some((r) => r.id === id));
    if (others.length) {
      box.append(el('p', 'Decided with them: ' + others.map(named).join(' ') + ' (the others of the same name).',
        'hint'));
    }
    (ans.decided || []).forEach((id) => state.ticked.delete(id));
    await drawDecided(ans);
    refreshReview();
    if (ans.changed.length || ans.gone.length) {
      box.append(el('p', 'The drawing shows what changed: ' + ans.changed.length.toLocaleString() +
        (ans.changed.length === 1 ? ' asset' : ' assets') + ' drawn again' + (ans.gone.length ? ', ' +
        ans.gone.length.toLocaleString() + ' no longer stored and taken away' : '') +
        '. Press Esc or Clear to undim the rest.', 'hint'));
    }
  }

  // drawDecided takes away the assets the decisions removed (a merge's
  // joined record), reads the proposals again, and draws the relations the
  // decisions wrote between assets already drawn; what changed is lit.
  async function drawDecided(ans) {
    // the focus itself can be what was joined to another asset
    const next = ans.changed.find((id) => cy.getElementById(id).nonempty());
    if (ans.gone.includes(state.focus) && next) {
      await focus(next, { noExpand: true, noOverlay: true, keepLayout: true, noSelect: true });
    }
    ans.gone.forEach((id) => {
      if (id !== state.focus) cy.remove(cy.getElementById(id));
    });
    // a decided proposal's line goes, also one drawn on its own
    state.proposalEdges.forEach((p, eid) => {
      if (!(ans.decided || []).includes(p.id)) return;
      cy.remove(cy.getElementById(eid));
      state.proposalEdges.delete(eid);
    });
    // an asset the proposals overlay brought in stays when its proposal is
    // decided, so what the decision changed can be seen
    ans.changed.forEach((id) => {
      const n = cy.getElementById(id);
      if (n.nonempty() && n.data('overlay') === 'proposals') n.data('overlay', '');
    });
    if (state.overlays.has('proposals')) await overlayProposals();
    const changed = ans.changed.filter((id) => cy.getElementById(id).nonempty()).slice(0, 50);
    const before = new Set(cy.edges().map((e) => e.id()));
    await linkDrawn(changed);
    for (const id of changed) {
      try {
        const d = await api('asset', { id }, true);
        const n = cy.getElementById(id);
        if (n.nonempty() && d.asset) {
          n.data('label', d.asset.label);
          n.data('display', display(d.asset));
        }
      } catch (err) {
        // an asset that cannot be read is left as it is drawn
      }
    }
    fetchOwners(changed);
    updateShown();
    if (changed.length) {
      spotlight('decided:' + Date.now(), 'What your decisions changed', () => {
        let c = cy.collection();
        changed.forEach((id) => { c = c.union(cy.getElementById(id)); });
        c = c.union(cy.edges().filter((e) => !before.has(e.id())));
        return { main: c, near: c.nodes().connectedEdges() };
      });
    }
  }

  // renderProposal shows a proposal in full, as the user is shown it to
  // decide, with what approving and declining do.
  async function renderProposal(edge) {
    const p = state.proposalEdges.get(edge.id());
    if (!p) return;
    const box = $('details');
    box.replaceChildren(el('h2', askedOf(p)));
    if (p.at_run_end) box.append(el('div', 'Amass decides it when the enumeration ends, unless you do first.', 'muted'));
    const about = el('div', null, 'actions');
    p.assets.forEach((a) => about.append(endLink(a.id, a.label, a.type)));
    box.append(el('h3', 'About'), about, el('p', 'Reading the proposal…', 'hint'));
    let d;
    try {
      d = await api('proposal', { id: p.id }, true);
    } catch (err) {
      if (state.selectedEdge === edge.id()) box.lastChild.replaceWith(el('p', String(err.message || err), 'error'));
      return;
    }
    if (state.selectedEdge !== edge.id()) return;
    box.lastChild.remove();
    box.append(window.AmassApp.why(d));
    if (d.status === 'proposed' && state.review && state.review.can_decide) {
      box.append(decisionControls(p, d));
    } else if (d.status === 'proposed') {
      box.append(el('p', (state.review && state.review.reason ? state.review.reason + ' ' : '') +
        'Decide through your assistant, which gives you an approval link to confirm, or with amass review.', 'hint'));
    }
  }

  // ---- attack paths ----

  const LIKELY = { high: ['High', '#dc2626'], medium: ['Medium', '#f59e0b'], low: ['Low', '#94a3b8'] };
  const GROUPS = { way_in: 'Way in', moving_on: 'Moving on', outcome: 'Outcome' };

  // overlayAttack plans the focus's attack paths, lists them, and draws the
  // first.
  async function overlayAttack() {
    if (state.inside) await leaveGroup();
    clearAttack();
    const note = $('attackNote');
    note.textContent = 'Reading the lenses and chaining their findings (up to a few minutes)…';
    let v;
    try {
      v = await api('attack_paths', { id: state.focus });
    } catch (err) {
      note.textContent = String(err.message || err);
      return;
    }
    if (!state.overlays.has('attack')) return;
    state.attack = v;
    const failed = (v.lenses || []).filter((l) => l.error).map((l) => l.lens);
    const cut = (v.lenses || []).filter((l) => l.truncated).map((l) => l.lens);
    note.textContent = v.paths.length ? v.paths.length + ' paths of ' + v.subject.label + ', from ' +
      v.findings.length + ' findings' : 'No attack paths: the lenses found nothing the rules chain.';
    if (failed.length) note.textContent += ' · could not read: ' + failed.join(', ');
    if (cut.length) note.textContent += ' · stopped early: ' + cut.join(', ');
    renderAttackList();
    if (v.paths.length) drawAttackPath(Math.min(state.attackPath, v.paths.length - 1));
  }

  function likelyBadge(level) {
    const [name, color] = LIKELY[level] || ['?', '#999'];
    const b = el('span', name, 'badge');
    b.style.background = color;
    return b;
  }

  // renderAttackList lists the paths, and the fixes that break the most.
  function renderAttackList() {
    const list = $('attackPaths');
    const fixes = $('attackFixes');
    list.replaceChildren();
    fixes.replaceChildren();
    const v = state.attack;
    $('fixesHead').hidden = !v || !v.fixes.length;
    if (!v) return;
    v.paths.forEach((p, i) => {
      const li = el('li', null, i === state.attackPath ? 'on' : '');
      li.dataset.spot = 'path:' + i;
      const b = el('button', null, 'link');
      b.type = 'button';
      b.append(likelyBadge(p.likelihood), document.createTextNode(' ' + p.summary));
      b.title = (p.complete ? 'Reaches an outcome' : 'Goes no further than ' + (v.states[p.ends] || p.ends)) +
        ' · click to draw it and dim the rest; click again to clear the dimming';
      b.addEventListener('click', () => {
        if (i === state.attackPath && cy.edges('.attack').nonempty()) {
          spotPath(i);
          return;
        }
        drawAttackPath(i);
        spotPath(i, true);
      });
      li.append(b);
      list.append(li);
    });
    v.fixes.slice(0, 10).forEach((f) => {
      const li = el('li');
      const b = el('button', null, 'link');
      b.type = 'button';
      b.append(el('strong', f.title), document.createTextNode(' breaks ' + f.paths + (f.paths === 1 ? ' path' : ' paths') +
        ': ' + f.fix));
      b.title = 'Draw the most likely path it breaks';
      b.addEventListener('click', () => {
        const i = v.paths.findIndex((p) => p.steps.includes(f.step));
        if (i >= 0) {
          drawAttackPath(i);
          spotPath(i, true);
        }
      });
      li.append(b);
      fixes.append(li);
    });
  }

  function clearAttackDrawing() {
    cy.remove(cy.elements().filter((x) => x.data('overlay') === 'attack' && x.id() !== state.focus &&
      !state.pinned.has(x.id())));
    cy.remove(cy.edges('.attack'));
    cy.nodes('.attacknode').removeClass('attacknode');
  }

  function clearAttack() {
    clearAttackDrawing();
    state.attack = null;
    $('attackNote').textContent = '';
    renderAttackList();
    updateShown();
  }

  // attackType guesses a target's type from its name, for one not stored.
  function attackType(t) {
    if (t.type) return t.type;
    if (t.name.includes('://')) return 'URL';
    if (/^[0-9.:[\]]+$/.test(t.name)) return 'IPAddress';
    return t.name.includes('.') ? 'FQDN' : 'Service';
  }

  // drawAttackPath draws one path: from the subject, a red arrow to the
  // assets of each step in turn, and a star where it ends.
  function drawAttackPath(index) {
    const v = state.attack;
    if (!v || !v.paths[index]) return;
    clearAttackDrawing();
    state.attackPath = index;
    saveHash();
    const path = v.paths[index];
    const mark = (n, fresh) => {
      if (fresh) n.data('overlay', 'attack');
      n.addClass('attacknode');
      return n;
    };
    const fresh = (id) => cy.getElementById(id).empty();
    const subjectFresh = fresh(v.subject.id);
    let prev = mark(addNode(v.subject, cy.getElementById(state.focus), 0, 1), subjectFresh);
    const ids = [];
    path.steps.forEach((si, k) => {
      const st = v.steps[si];
      // a target reached through other assets (vulnerable software: its
      // host, then the service) is drawn at the end of a chain of them
      const via = [];
      const place = (t, near, j, of) => {
        const id = t.id || 'atk:' + si + ':' + (t.type || '') + ':' + t.name;
        const f = fresh(drawnID(id));
        const n = addNode({ id, type: attackType(t), label: t.name }, near, j, of);
        if (isStandIn(n.id())) n.addClass('virtual');
        else if (f) ids.push(n.id());
        return mark(n, f);
      };
      let nodes = st.targets.slice(0, 3).map((t, j) => {
        const of = Math.min(3, st.targets.length);
        if (!t.via || !t.via.length) return place(t, prev, j, of);
        const chain = t.via.map((v) => v);
        chain.push(t);
        const drawn = [];
        chain.forEach((c, i) => drawn.push(place(c, i ? drawn[i - 1] : prev, i ? 0 : j, i ? 1 : of)));
        via.push(drawn);
        return drawn[0];
      });
      if (!nodes.length) {
        // a step that names no asset (a sign-in, the people) is drawn as itself
        const id = 'atk:step:' + si;
        const f = fresh(id);
        const label = st.rule === 'phishing-the-people' ? plainCount(st) : st.title;
        const n = addNode({ id, type: st.rule === 'phishing-the-people' ? 'Person' : 'Account', label }, prev, 0, 1);
        n.addClass('virtual');
        nodes = [mark(n, f)];
      }
      nodes.forEach((n, j) => {
        const eid = 'atk:' + path.id + ':' + k + ':' + j;
        cy.add({ group: 'edges', classes: 'attack', data: { id: eid, source: prev.id(), target: n.id(),
          label: (k + 1) + '. ' + st.techniques.map((t) => t.id).join(' '), overlay: 'attack', step: si, path: index } });
      });
      // the chains: host to service ('listens on'), service to the software
      // it runs ('runs')
      via.forEach((drawn, j) => {
        for (let i = 1; i < drawn.length; i++) {
          const eid = 'atk:' + path.id + ':' + k + ':' + j + ':via:' + i;
          if (cy.getElementById(eid).nonempty()) continue;
          cy.add({ group: 'edges', classes: 'attack attackvia', data: { id: eid, source: drawn[i - 1].id(),
            target: drawn[i].id(), label: i === drawn.length - 1 ? 'runs' : 'listens on', overlay: 'attack', step: si,
            path: index } });
        }
      });
      // the path goes on from where the step's first target ends
      prev = via.length && st.targets[0].via && st.targets[0].via.length ? via[0][via[0].length - 1] : nodes[0];
    });
    // where it ends
    const endID = 'atk:end:' + path.id;
    const endTitle = path.complete ? (v.outcomes[path.outcome] || {}).title : v.states[path.ends];
    const end = addNode({ id: endID, type: 'Identifier', label: 'Someone ' + (endTitle || path.ends) }, prev, 0, 1);
    end.addClass('attackend');
    mark(end, true);
    cy.add({ group: 'edges', classes: 'attack', data: { id: 'atk:' + path.id + ':end', source: prev.id(), target: endID,
      label: path.complete ? 'outcome' : 'goes no further', overlay: 'attack', step: -1, path: index } });
    makeRoom();
    fetchOwners(ids);
    renderAttackList();
    updateShown();
    arrange();
    markSpotLegend();
  }

  function plainCount(st) {
    return st.count + (st.count === 1 ? ' person or mailbox' : ' people and mailboxes');
  }

  // renderAttackStep explains a step of the drawn path.
  // vulnLink is where to read about a vulnerability: the reference it was
  // stored with (a web address only), else NVD's page for a CVE.
  function vulnLink(v) {
    if (v.reference && /^https?:\/\//i.test(v.reference)) return v.reference;
    if (/^CVE-\d{4}-\d+$/i.test(v.id)) return 'https://nvd.nist.gov/vuln/detail/' + v.id.toUpperCase();
    return '';
  }

  // renderVulns lists every vulnerability a step rests on: known exploited
  // first, each with its score, the software and where it runs, and whether
  // it was matched from the local data or stored in the database.
  function renderVulns(box, vulns) {
    const kev = vulns.filter((v) => v.kev).length;
    const stored = vulns.filter((v) => v.stored).length;
    box.append(el('h3', 'Vulnerabilities (' + vulns.length.toLocaleString() + ')'));
    const parts = [];
    if (kev) parts.push(kev + ' known exploited (CISA KEV)');
    if (stored) parts.push(stored + ' stored in the database');
    if (vulns.length - stored) parts.push((vulns.length - stored) + ' matched by version from the local data');
    box.append(el('p', parts.join(' · '), 'hint'));
    const t = el('table', null, 'vulns');
    vulns.forEach((v) => {
      const tr = el('tr', null, v.kev ? 'kev' : '');
      const id = el('td');
      const href = vulnLink(v);
      if (href) {
        const a = el('a', v.id);
        a.href = href;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        id.append(a);
      } else {
        id.textContent = v.id;
      }
      if (v.kev) id.append(el('span', 'KEV', 'badge kevbadge'));
      if (v.stored) id.append(el('span', 'stored', 'badge storedbadge'));
      const score = el('td', v.score ? v.score.toFixed(1) + (v.severity ? ' ' + v.severity.toLowerCase() : '') : '');
      const what = el('td');
      const bits = [];
      if (v.software) bits.push(v.software);
      if (v.where) bits.push('on ' + v.where);
      if (v.kev && v.kev_added) bits.push('known exploited since ' + v.kev_added);
      if (v.stored && v.stored_by) bits.push('stored by ' + v.stored_by);
      what.textContent = bits.join(' · ');
      if (v.description) what.append(el('div', v.description, 'muted'));
      tr.append(id, score, what);
      t.append(tr);
    });
    box.append(t);
  }

  function renderAttackStep(edge) {
    const v = state.attack;
    if (!v) return;
    const path = v.paths[edge.data('path')];
    const si = edge.data('step');
    const box = $('details');
    box.replaceChildren();
    if (!path) return;
    if (si < 0) {
      const endTitle = path.complete ? (v.outcomes[path.outcome] || {}).title : v.states[path.ends];
      box.append(el('h2', 'Where it ends'), el('p', 'Someone ' + endTitle + '.'),
        el('p', path.complete ? 'The path reaches an outcome.' : 'The rules chain this way in no further: it is listed ' +
          'so that it is not lost.', 'hint'));
      renderPathSteps(box, path);
      return;
    }
    const st = v.steps[si];
    const k = path.steps.indexOf(si);
    box.append(el('h2', st.title), el('div', 'Step ' + (k + 1) + ' of ' + path.steps.length + ' · ' + (GROUPS[st.group] || st.group) +
      ' · ' + st.tactic, 'muted'));
    const t = el('table');
    const row = (key, val) => {
      const tr = el('tr');
      const td = el('td');
      if (val instanceof Node) td.append(val); else td.textContent = val;
      tr.append(el('td', key), td);
      t.append(tr);
    };
    row('how likely', likelyBadge(st.likelihood));
    row('gives', v.states[st.leads_to] ? 'someone who ' + v.states[st.leads_to] :
      'someone who ' + ((v.outcomes[st.leads_to] || {}).title || st.leads_to));
    const techs = el('div');
    st.techniques.forEach((tq) => {
      const a = el('a', tq.id + ' ' + tq.name);
      a.href = 'https://attack.mitre.org/' + (tq.id.startsWith('TA') ? 'tactics/' + tq.id : 'techniques/' +
        tq.id.replace('.', '/')) + '/';
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      const line = el('div');
      line.append(a);
      techs.append(line);
    });
    row('ATT&CK', techs);
    box.append(t, el('h3', 'What could happen'), el('p', st.plain));
    if (st.targets.length) {
      box.append(el('h3', 'What it rests on' + (st.count > st.targets.length ? ' (' + st.count + ' in all)' : '')));
      const ul = el('ul', null, 'bullets');
      st.targets.forEach((tg) => {
        const li = el('li');
        const part = (x) => (x.id ? endLink(x.id, x.name, x.type) : document.createTextNode(x.name));
        li.append(part(tg));
        (tg.via || []).slice().reverse().forEach((v, i) => li.append(document.createTextNode(i ? ' at ' : ' on '), part(v)));
        ul.append(li);
      });
      box.append(ul);
    }
    if (st.details && st.details.length) {
      box.append(el('h3', 'The findings'));
      const ul = el('ul', null, 'bullets');
      st.details.slice(0, 10).forEach((d) => ul.append(el('li', d)));
      box.append(ul);
    }
    if (st.vulns && st.vulns.length) renderVulns(box, st.vulns);
    box.append(el('h3', 'How to break this step'), el('p', st.fix));
    if (st.misleads && st.misleads.length) {
      box.append(el('h3', 'When it can be wrong'));
      const ul = el('ul', null, 'bullets');
      st.misleads.forEach((m) => ul.append(el('li', m)));
      box.append(ul);
    }
    renderPathSteps(box, path);
  }

  // renderPathSteps lists a path's steps, each a link to its arrow.
  function renderPathSteps(box, path) {
    const v = state.attack;
    box.append(el('h3', 'The whole path'));
    const ol = el('ol', null, 'bullets');
    path.steps.forEach((si, k) => {
      const li = el('li');
      const b = el('button', v.steps[si].title, 'link');
      b.type = 'button';
      b.addEventListener('click', () => {
        const ed = cy.edges('.attack').filter((x) => x.data('step') === si && x.data('path') === state.attackPath)[0];
        if (ed) {
          cy.elements().unselect();
          ed.select();
          state.selectedEdge = ed.id();
          renderAttackStep(ed);
        }
      });
      li.append(b, document.createTextNode(' (' + v.steps[si].likelihood + ')'));
      ol.append(li);
    });
    box.append(ol, el('p', 'Plan only: nothing was tested, probed or contacted to make this path.', 'hint'));
  }

  // ---- overview map ----

  // the map shows the whole drawing and the part in view; clicking or
  // dragging on it moves the view there
  let mapTimer = 0;
  let mapBox = null;
  function scheduleMap() {
    if (mapTimer) return;
    mapTimer = setTimeout(() => { mapTimer = 0; drawMap(); }, 120);
  }

  function drawMap() {
    const canvas = $('minimap');
    const show = state.minimap && state.dims === 2 && cy.nodes().length > 0;
    canvas.hidden = !show;
    if (!show) return;
    const w = canvas.clientWidth;
    const h = canvas.clientHeight;
    const ratio = window.devicePixelRatio || 1;
    if (canvas.width !== w * ratio) {
      canvas.width = w * ratio;
      canvas.height = h * ratio;
    }
    const ctx = canvas.getContext('2d');
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const nodes = cy.nodes().not('.hidden');
    const ext = cy.extent();
    const bb = nodes.boundingBox();
    const x1 = Math.min(bb.x1, ext.x1);
    const y1 = Math.min(bb.y1, ext.y1);
    const x2 = Math.max(bb.x2, ext.x2);
    const y2 = Math.max(bb.y2, ext.y2);
    const pad = 6;
    const k = Math.min((w - 2 * pad) / Math.max(1, x2 - x1), (h - 2 * pad - 14) / Math.max(1, y2 - y1));
    const ox = pad + ((w - 2 * pad) - (x2 - x1) * k) / 2;
    const oy = pad + ((h - 2 * pad - 14) - (y2 - y1) * k) / 2;
    mapBox = { x1, y1, k, ox, oy };
    nodes.forEach((n) => {
      const p = n.position();
      ctx.fillStyle = n.data('color') || '#888';
      ctx.globalAlpha = n.hasClass('outscope') || n.hasClass('stale') ? 0.35 : 1;
      const size = n.id() === state.focus ? 4 : 2.4;
      ctx.fillRect(ox + (p.x - x1) * k - size / 2, oy + (p.y - y1) * k - size / 2, size, size);
    });
    ctx.globalAlpha = 1;
    const css = getComputedStyle(document.documentElement);
    ctx.strokeStyle = css.getPropertyValue('--accent').trim() || '#2563eb';
    ctx.lineWidth = 1.5;
    ctx.strokeRect(ox + (ext.x1 - x1) * k, oy + (ext.y1 - y1) * k, (ext.x2 - ext.x1) * k, (ext.y2 - ext.y1) * k);
    ctx.fillStyle = css.getPropertyValue('--muted').trim() || '#666';
    ctx.font = '10px system-ui, sans-serif';
    const total = state.summary ? state.summary.total_assets : 0;
    const drawn = cy.nodes().not('.group').length;
    ctx.fillText(drawn.toLocaleString() + (total ? ' of ' + total.toLocaleString() : '') + ' assets drawn', pad, h - 5);
  }

  function mapPan(ev) {
    if (!mapBox) return;
    const r = $('minimap').getBoundingClientRect();
    const mx = mapBox.x1 + (ev.clientX - r.left - mapBox.ox) / mapBox.k;
    const my = mapBox.y1 + (ev.clientY - r.top - mapBox.oy) / mapBox.k;
    const g = $('graph');
    cy.pan({ x: g.clientWidth / 2 - mx * cy.zoom(), y: g.clientHeight / 2 - my * cy.zoom() });
  }

  // ---- overlays ----

  // ---- signals ----

  // overlaySignals draws one family of signals for the asset's
  // organization: each finding haloed by its decision, a line from the
  // organization for each signal, and the stored relations the signals rest
  // on.
  async function overlaySignals(id, family) {
    if (state.inside) await leaveGroup();
    clearSignals(family);
    const note = $('corrNote');
    const name = FAMILIES.find(([f]) => f === family)[1];
    note.textContent = name + ': finding them…';
    let v;
    try {
      v = await api('signals', { id, family });
    } catch (err) {
      note.textContent = name + ': ' + String(err.message || err);
      return;
    }
    if (!state.overlays.has(family)) return;
    state.signalViews[family] = v;
    const mark = (ele) => { if (!ele.data('overlay')) ele.data('overlay', family); };
    const isNew = (nid) => cy.getElementById(nid).empty();
    const orgNew = isNew(v.org.id);
    const org = addNode(v.org, cy.getElementById(id), 0, 1);
    if (orgNew) mark(org);
    const ids = [];
    v.findings.forEach((f, i) => {
      const asked = f.id || VIRTUAL + f.name;
      const fresh = isNew(drawnID(asked));
      const node = addNode({ id: asked, type: f.type, label: f.name }, org, i, v.findings.length);
      const nid = node.id();
      if (fresh) mark(node);
      if (isStandIn(nid)) node.addClass('virtual');
      else ids.push(nid);
      node.addClass('finding fam-' + family + ' dec-' + family + '-' + f.decision);
      state.findings.set(nid, (state.findings.get(nid) || []).filter((x) => x.family !== family).concat([{ family, f }]));
      if (state.witness) {
        f.nodes.forEach((n, k) => {
          const wfresh = isNew(n.id);
          const w = addNode(n, node, k, f.nodes.length);
          if (wfresh) mark(w);
        });
        f.edges.forEach((ed) => {
          const eid = edgeID(ed.id);
          const efresh = isNew(eid);
          addEdge(ed);
          const edge = cy.getElementById(eid);
          if (efresh) mark(edge);
          edge.addClass('witness wit-' + family);
        });
      }
      // an own domain is tied by no one stored relation: its line is named by what ties it (in scope,
      // registrant or website) and says which stored relations it stands for
      const signals = f.signals.length ? f.signals :
        [{ id: '', title: f.decision === 'in_scope' ? (f.tie || 'its domain') : 'found', strength: '',
          stands: f.tie_hops || '' }];
      signals.forEach((sg) => {
        const eid = 'sig:' + family + ':' + v.org.id + ':' + nid + ':' + (sg.id || sg.title);
        if (cy.getElementById(eid).empty()) {
          cy.add({ group: 'edges', classes: 'signal sig-' + family + (sg.strength ? ' ' + sg.strength : '') +
            (sg.lowered ? ' lowered' : ''), data: { id: eid, source: v.org.id, target: nid, label: sg.title, overlay: family } });
        }
        state.signalEdges.set(eid, { family, f, signal: sg, nid, org: v.org });
      });
    });
    makeRoom();
    updateFast();
    fetchOwners(ids);
    renderSignalLegend();
    note.textContent = '';
    updateShown();
  }

  // clearSignals takes one family's signals off the drawing, with what only
  // they brought in.
  function clearSignals(family) {
    cy.remove(cy.elements().filter((x) => x.data('overlay') === family && x.id() !== state.focus &&
      !state.pinned.has(x.id())));
    cy.edges('.wit-' + family).removeClass('wit-' + family).filter((x) => !FAMILIES.some(([f]) => x.hasClass('wit-' + f)))
      .removeClass('witness');
    (DECISIONS[family] || []).forEach(([d]) => cy.nodes('.dec-' + family + '-' + d).removeClass('dec-' + family + '-' + d));
    cy.nodes('.fam-' + family).removeClass('fam-' + family);
    state.findings.forEach((list, nid) => {
      const rest = list.filter((x) => x.family !== family);
      if (rest.length) state.findings.set(nid, rest); else state.findings.delete(nid);
    });
    cy.nodes('.finding').filter((n) => !state.findings.has(n.id())).removeClass('finding');
    state.signalEdges.forEach((v, eid) => { if (v.family === family) state.signalEdges.delete(eid); });
    delete state.signalViews[family];
    renderSignalLegend();
    updateShown();
  }

  // renderSignalLegend lists each family drawn, by decision, with counts.
  function renderSignalLegend() {
    const list = $('rings');
    list.replaceChildren();
    FAMILIES.forEach(([family, name]) => {
      const v = state.signalViews[family];
      if (!v) return;
      const head = el('li', null, 'head');
      head.append(el('strong', name + ' of ' + v.org.label), el('span', v.findings.length.toLocaleString(), 'count'));
      head.dataset.spot = 'family:' + family;
      head.classList.add('spotable');
      head.title = 'Click to light every finding and signal here and dim the rest; click again to clear';
      head.addEventListener('click', () => spotFamily(family, name + ' of ' + v.org.label));
      list.append(head);
      DECISIONS[family].forEach(([d, label, color]) => {
        const n = (v.decisions || {})[d] || 0;
        const li = el('li', null, n ? '' : 'empty');
        const sw = el('span', null, 'ring');
        sw.style.borderColor = color;
        li.append(sw, el('span', label), el('span', n.toLocaleString(), 'count'));
        if (n) {
          li.dataset.spot = 'decision:' + family + ':' + d;
          li.classList.add('spotable');
          li.title = 'Click to light these findings and their signals and dim the rest; click again to clear';
          li.addEventListener('click', () => spotDecision(family, d, name + ': ' + label));
        }
        list.append(li);
      });
      if (v.truncated) list.append(el('li', 'The first ' + v.findings.length + (v.reason ? ' (' + v.reason + ')' : ''), 'muted'));
    });
    markSpotLegend();
  }

  async function refreshOverlays() {
    if (!state.focus) return;
    if (state.overlays.has('proposals') && !state.proposalsView) await overlayProposals();
    if (state.overlays.has('attack') && (!state.attack || state.attack.subject.id !== state.focus)) {
      // another subject's paths start at its first; on a first load the
      // path the address names is kept
      if (state.attack) state.attackPath = 0;
      await overlayAttack();
    }
    for (const [family] of FAMILIES) {
      if (state.overlays.has(family)) await overlaySignals(state.focus, family);
    }
  }

  // signalCatalog reads, once, what every signal finds and why it counts.
  async function signalCatalog() {
    if (!state.catalog) state.catalog = await api('signal_catalog', {}, true);
    return state.catalog;
  }

  // renderSignal explains a signal line: the catalog's account of the
  // signal, how it counts here, the relations it rests on, and the finding.
  async function renderSignal(edge) {
    const box = $('details');
    const v = state.signalEdges.get(edge.id());
    if (!v) return;
    const sg = v.signal;
    // an own domain's line is no signal: it is the organization's tie to its own domain
    relationHead(box, sg.title, sg.stands ? 'A domain of the organization · not one stored relation' :
      'A signal · ' + FAMILIES.find(([f]) => f === v.family)[1].toLowerCase(),
      endOf(edge.data('source')), endOf(edge.data('target')));
    let def = null;
    try {
      def = sg.id ? (await signalCatalog())[sg.id] : null;
    } catch (err) {
      def = null;
    }
    if (state.selectedEdge !== edge.id()) return;
    const t = el('table');
    const row = (k, val) => {
      if (val === undefined || val === null || val === '') return;
      const tr = el('tr');
      tr.append(el('td', k), el('td', String(val)));
      t.append(tr);
    };
    if (def) {
      row('strength', def.strength + (def.tiebreaker ? ' (tiebreaker)' : '') + ' · ' + def.kind + ' · weight ' + def.weight);
    }
    row('counts here as', sg.lowered ? 'supporting: ' + ({ stale: 'its evidence is stale', contributed:
      'it rests on what assistants contributed', unvetted: 'found only through domains admitted without a person' })[sg.lowered] :
      (sg.strength || ''));
    row('found through', sg.via);
    row('stands for', sg.stands);
    if (def) {
      row('asserted by', def.asserted_by + (def.asserted_reason ? ': ' + def.asserted_reason : ''));
      row('goes stale', def.stale_after_days ? 'after ' + def.stale_after_days + ' days unseen' : '');
    }
    box.append(t);
    if (def) {
      box.append(el('h3', 'What it finds'), el('p', def.finds), el('h3', 'Why it counts'), el('p', def.rationale));
      if (def.guards && def.guards.length) {
        box.append(el('h3', 'What stops it from misfiring'));
        const ul = el('ul', null, 'bullets');
        def.guards.forEach((g) => ul.append(el('li', g)));
        box.append(ul);
      }
      if (def.counter_indications && def.counter_indications.length) {
        box.append(el('h3', 'When it can still mislead'));
        const ul = el('ul', null, 'bullets');
        def.counter_indications.forEach((g) => ul.append(el('li', g)));
        box.append(ul);
      }
    }
    // the relations this signal rests on (all the finding's, when the lens
    // keeps them together)
    const rels = (sg.edges && sg.edges.length ? v.f.edges.filter((x) => sg.edges.includes(x.id)) : v.f.edges);
    box.append(el('h3', 'The relations it rests on'));
    if (!rels.length) box.append(el('p', 'None are stored as relations: the lens read it from the assets themselves.', 'hint'));
    const names = new Map(v.f.nodes.map((n) => [n.id, n]));
    const ul = el('ul', null, 'bullets');
    rels.forEach((r) => {
      const li = el('li');
      const from = names.get(r.from) || { id: r.from, label: r.from };
      const to = names.get(r.to) || { id: r.to, label: r.to };
      const link = el('button', r.label + (r.detail ? ' (' + r.detail + ')' : ''), 'link');
      link.type = 'button';
      link.title = 'Select the relation';
      link.addEventListener('click', () => {
        const ed = cy.getElementById(edgeID(r.id));
        if (ed.nonempty()) {
          cy.elements().unselect();
          ed.select();
          selectEdge(ed).catch(showError);
        }
      });
      li.append(endLink(from.id, from.label, from.type), el('span', ' → '), link, el('span', ' → '),
        endLink(to.id, to.label, to.type));
      ul.append(li);
    });
    box.append(ul);
    if (rels.length) {
      const show = el('button', 'Light up these relations');
      show.type = 'button';
      show.addEventListener('click', () => spotlight('rels:' + edge.id(), 'What ' + sg.title + ' rests on', () => {
        let lit = edge;
        rels.forEach((r) => { lit = lit.union(cy.getElementById(edgeID(r.id))); });
        return { main: lit };
      }));
      box.append(show);
    }
    box.append(el('h3', 'The finding'));
    box.append(findingBlock(v.family, v.f));
  }

  // findingBlock is a finding's decision, score, signals and notes.
  function findingBlock(family, f) {
    const div = el('div', null, 'owner');
    const dec = (DECISIONS[family] || []).find(([d]) => d === f.decision);
    const line = el('div');
    const ring = el('span', null, 'ring');
    ring.style.borderColor = dec ? dec[2] : '#999';
    ring.style.display = 'inline-block';
    ring.style.verticalAlign = 'middle';
    line.append(ring, el('span', ' ' + (dec ? dec[1] : f.decision) + (f.score ? ' · score ' + f.score : '')));
    div.append(line);
    const names = f.signals.map((sg) => sg.title + (sg.lowered ? ' (' + sg.lowered + ')' : ''));
    if (names.length) div.append(el('div', 'Signals: ' + names.join(', '), 'path'));
    (f.notes || []).forEach((n) => div.append(el('div', n, 'path')));
    return div;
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
    if (state.inside) return;
    applyScope();
    const counts = new Map();
    let none = 0;
    let standIn = 0;
    const names = new Map();
    cy.nodes().not('.group').forEach((n) => {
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
      name.title = 'Select it';
      name.addEventListener('click', () => showAsset(id).catch(showError));
      li.append(ring, name, el('span', n, 'count'));
      list.append(li);
    });
    for (const [label, n, dashed] of [['Registered through a privacy service', standIn, true], ['Not known', none, false]]) {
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

  // swatch is a type's colour, shaded as in the drawing.
  function swatch(color) {
    const sw = el('span', null, 'swatch');
    const [light, base, dark] = shades(color);
    sw.style.background = 'radial-gradient(circle at 50% 50%, ' + light + ', ' + base + ' 50%, ' + dark + ')';
    return sw;
  }

  // renderTypes lists every type in the database: how many are drawn and
  // stored, a box to show or hide them, and a button to bring in those linked
  // to the target.
  function renderTypes() {
    const s = state.summary;
    if (!s || state.inside) return;
    const drawn = new Map();
    cy.nodes().not('.group').forEach((n) => drawn.set(n.data('type'), (drawn.get(n.data('type')) || 0) + 1));
    const target = cy.getElementById(state.target || state.focus);
    const targetName = target.nonempty() ? target.data('label') : 'the focus';
    $('target').textContent = targetName;
    const near = new Map();
    if (target.nonempty()) {
      target.neighborhood('node').not('.group').forEach((n) => near.set(n.data('type'), (near.get(n.data('type')) || 0) + 1));
    }
    const list = $('types');
    list.replaceChildren();
    s.assets.forEach((c) => {
      const type = c.type;
      const li = el('li', null, c.count ? '' : 'empty');
      const box = el('input');
      box.type = 'checkbox';
      box.checked = !state.hiddenTypes.has(type);
      box.title = (box.checked ? 'Hide ' : 'Show ') + type + ' in the drawing';
      box.addEventListener('change', () => {
        if (box.checked) state.hiddenTypes.delete(type); else state.hiddenTypes.add(type);
        cy.elements().forEach(applyFilter);
        schedule3D();
        renderTypes();
        saveHash();
      });
      const count = el('span', null, 'count');
      count.append(el('b', (drawn.get(type) || 0).toLocaleString()), document.createTextNode(' / ' + c.count.toLocaleString()));
      count.title = (drawn.get(type) || 0).toLocaleString() + ' drawn of ' + c.count.toLocaleString() + ' stored';
      li.append(box, swatch(typeColor(type)), el('span', type), count);
      // + brings in the target's neighbours of this type not drawn yet
      const counts = state.targetCounts && state.targetCounts.id === (state.target || state.focus) ? state.targetCounts.byType : null;
      const left = counts ? Math.max(0, (counts[type] || 0) - (near.get(type) || 0)) : null;
      const plus = el('button', left === null ? '+' : '+' + left.toLocaleString(), 'bring' + (left ? ' some' : ''));
      plus.type = 'button';
      plus.disabled = left === 0;
      plus.title = left === null ? 'Bring in the ' + type + ' assets linked to ' + targetName :
        left ? 'Bring in the ' + left.toLocaleString() + ' ' + type + ' linked to ' + targetName + ' that are not drawn' :
          'Nothing more of this type is linked to ' + targetName;
      plus.addEventListener('click', () => bringType(type).catch(showError));
      if (left === 0 || !c.count) plus.style.visibility = 'hidden';
      li.append(plus);
      list.append(li);
    });
  }

  let typesTimer = 0;
  function scheduleTypes() {
    clearTimeout(typesTimer);
    typesTimer = setTimeout(renderTypes, 120);
  }

  // bringType brings in the target's neighbours of a type, through its
  // group when it has one.
  async function bringType(type) {
    if (state.inside) await leaveGroup();
    const id = state.target || state.focus;
    if (!id) return;
    state.hiddenTypes.delete(type);
    cy.elements().forEach(applyFilter);
    const group = GROUP + id + ':' + type;
    if (cy.getElementById(group).nonempty()) await openGroup(group);
    else await expand(id, { types: [type], labels: filterLabels(), limit: GROUP_PAGE });
    renderTypes();
    saveHash();
  }

  // bringIn is what a double-click does: a group opens, an asset brings in
  // its neighbours.
  function bringIn(id) {
    if (state.inside) {
      if (id !== state.inside.of) toggleChosen(id);
      return Promise.resolve();
    }
    return id.startsWith(GROUP) ? openGroup(id) : expand(id);
  }

  // ---- looking inside a group ----

  // enterGroup sets the drawing aside and draws the group's assets one by
  // one, a page at a time, around the asset they are linked to.
  async function enterGroup(gid) {
    const g = cy.getElementById(gid);
    if (g.empty()) return;
    const of = cy.getElementById(g.data('of'));
    if (of.empty()) return;
    const type = g.data('type');
    state.hiddenTypes.delete(type);
    state.inside = { gid, of: of.id(), type, parent: { id: of.id(), type: of.data('type'), label: of.data('label') },
      offset: 0, total: 0, shown: 0, next: 0, chosen: new Map(), edges: new Map(), nodes: new Map(),
      viewport: { zoom: cy.zoom(), pan: Object.assign({}, cy.pan()) }, saved: null };
    $('tip').hidden = true;
    state.inside.saved = cy.elements().remove();
    try {
      await insidePage(0);
    } catch (err) {
      await leaveGroup();
      throw err;
    }
  }

  // insidePage draws one page of the group's assets.
  async function insidePage(offset) {
    const s = state.inside;
    if (!s) return;
    const page = await api('neighbors', { id: s.of, types: [s.type], labels: filterLabels(), offset, limit: INSIDE_PAGE });
    if (state.inside !== s) return;
    cy.elements().remove();
    const p = addNode(s.parent);
    p.addClass('insideparent');
    page.nodes.forEach((n, i) => {
      s.nodes.set(n.id, n);
      const node = addNode(n, p, i, page.nodes.length);
      node.toggleClass('chosen', s.chosen.has(n.id));
      node.toggleClass('already', s.saved.getElementById(n.id).nonempty());
    });
    page.edges.forEach((ed) => {
      addEdge(ed);
      s.edges.set(ed.from === s.of ? ed.to : ed.from, ed);
    });
    Object.assign(s, { offset, total: page.total, shown: page.nodes.length, next: page.next || 0 });
    // rings around the asset, each a little larger than the one inside it
    const ring = new Map();
    let k = 0;
    let room = 14;
    page.nodes.forEach((n) => {
      if (room === 0) { k++; room = 14 + 8 * k; }
      ring.set(n.id, k);
      room--;
    });
    cy.layout({ name: 'concentric', concentric: (n) => (n.id() === s.of ? 1000 : 999 - (ring.get(n.id()) || 0)),
      levelWidth: () => 1, minNodeSpacing: 34, fit: true, padding: 40, animate: false }).run();
    fetchOwners(page.nodes.map((n) => n.id));
    renderInside();
    updateShown();
    $('details').replaceChildren(el('p', 'Click an asset to see everything about it. Double-click it (in 3D, ' +
      'right-click) to choose it to bring out when you leave.', 'hint'));
  }

  // toggleChosen marks an asset inside the group to bring out, or not.
  function toggleChosen(id) {
    const s = state.inside;
    if (!s || !s.nodes.has(id)) return;
    if (s.chosen.has(id)) s.chosen.delete(id);
    else s.chosen.set(id, { node: s.nodes.get(id), edge: s.edges.get(id) });
    cy.getElementById(id).toggleClass('chosen', s.chosen.has(id));
    renderInside();
  }

  // leaveGroup puts the drawing back as it was, with the chosen assets
  // brought out beside the group, which keeps the rest.
  async function leaveGroup() {
    const s = state.inside;
    if (!s) return;
    state.inside = null;
    $('inside').hidden = true;
    $('tip').hidden = true;
    cy.elements().remove();
    s.saved.restore();
    const g = cy.getElementById(s.gid);
    const near = g.nonempty() ? g : cy.getElementById(s.of);
    const ids = [];
    let i = 0;
    s.chosen.forEach(({ node, edge }, id) => {
      if (cy.getElementById(id).empty()) {
        const added = addNode(node, near, i++, s.chosen.size);
        if (added && added.nonempty()) added.data('via', s.of);
        ids.push(id);
      }
      if (edge) addEdge(edge);
    });
    if (g.nonempty() && ids.length) {
      const left = g.data('count') - ids.length;
      if (left <= 0) cy.remove(g);
      else g.data({ count: left, display: left.toLocaleString() + ' more ' + s.type, label: left + ' more ' + s.type });
    }
    cy.elements().forEach(applyFilter);
    cy.viewport({ zoom: s.viewport.zoom, pan: s.viewport.pan });
    afterAdding(ids);
    // what was brought out finds its place among the rest
    if (ids.length) arrange();
    renderOwners();
    renderTypes();
    if (ids.length === 1) {
      cy.getElementById(ids[0]).select();
      await select(ids[0]);
    } else {
      state.selected = '';
      $('details').replaceChildren(el('p', ids.length ? ids.length + ' assets were brought out of the group.' :
        'Click an asset to see everything about it.', 'hint'));
    }
  }

  // renderInside is the bar over the drawing while inside a group.
  function renderInside() {
    const s = state.inside;
    const bar = $('inside');
    if (!s) {
      bar.hidden = true;
      return;
    }
    bar.replaceChildren();
    const where = el('div', null, 'where');
    where.append(el('div', 'Inside a group', 'eyebrow'),
      el('div', s.total.toLocaleString() + ' ' + s.type + ' linked to ' + s.parent.label, 't'),
      el('div', (s.shown ? (s.offset + 1).toLocaleString() + '–' + (s.offset + s.shown).toLocaleString() : '0') +
        ' shown · ' + s.chosen.size.toLocaleString() + ' chosen to bring out', 'k'));
    const btn = (text, title, fn, cls) => {
      const b = el('button', text, cls);
      b.type = 'button';
      b.title = title;
      b.addEventListener('click', () => Promise.resolve(fn()).catch(showError));
      return b;
    };
    const prev = btn('◀', 'The previous ' + INSIDE_PAGE, () => insidePage(Math.max(0, s.offset - INSIDE_PAGE)));
    prev.disabled = s.offset === 0;
    const next = btn('▶', 'The next ' + INSIDE_PAGE, () => insidePage(s.next));
    next.disabled = !s.next;
    const all = btn('Choose all shown', 'Bring out every asset on this page when leaving', () => {
      s.nodes.forEach((n, id) => {
        if (cy.getElementById(id).nonempty() && !s.chosen.has(id)) toggleChosen(id);
      });
    });
    const leave = btn(s.chosen.size ? 'Leave, bringing ' + s.chosen.size + ' out' : 'Leave', 'Back to the drawing (Esc)',
      leaveGroup, 'primary');
    const row = el('div', null, 'buttons');
    row.append(prev, next, all, leave);
    bar.append(where, row);
    bar.hidden = false;
  }

  // targetOn makes an asset the target of the + buttons, and counts its
  // neighbours by type.
  async function targetOn(id) {
    state.target = id;
    renderTypes();
    try {
      const peek = await api('neighbors', { id, limit: 1 }, true);
      state.targetCounts = { id, byType: peek.by_type || {} };
    } catch (err) {
      state.targetCounts = null;
    }
    if (state.target === id) renderTypes();
  }

  function renderSummary() {
    const s = state.summary;
    s.assets.forEach((c) => typeColor(c.type));
    applyTheme();
    renderTypes();
    renderLegend('labels', s.relations.map((c) => ({ name: c.label, count: c.count })), state.hiddenLabels);
    $('assetTotal').textContent = (s.exact ? '' : '≥ ') + s.total_assets.toLocaleString();
    $('relationTotal').textContent = s.exact ? s.total_relations.toLocaleString() : 'not counted';
    updateShown();
  }

  // ---- the menu bar and the review window ----

  // openMenu opens a menu of the bar by its name (file, view, chart, go,
  // window, help), closing any other; an empty name closes them all.
  function openMenu(name, focusFirst) {
    openSub(null);
    document.querySelectorAll('#menubar .mtop').forEach((b) => {
      const on = b.dataset.menu === name;
      // only the menu pointing just opened waits for its click
      if (!on) delete b.dataset.pointed;
      b.setAttribute('aria-expanded', String(on));
      b.nextElementSibling.hidden = !on;
      if (on && focusFirst) {
        const first = menuItems(b.nextElementSibling)[0];
        if (first) first.focus(); else b.focus();
      }
    });
    if (name === 'chart') renderChartItems();
    if (name === 'go') renderGoTarget();
  }

  function openMenuName() {
    const b = document.querySelector('#menubar .mtop[aria-expanded="true"]');
    return b ? b.dataset.menu : '';
  }

  // menuItems are what the arrow keys move between in an open menu: in a
  // submenu, its own items
  function menuItems(drop) {
    const sub = document.activeElement && document.activeElement.closest('.mdrop.sub');
    const within = sub && drop.contains(sub) ? sub : drop;
    return [...within.querySelectorAll('button, select, input')].filter((x) => !x.disabled && x.offsetParent &&
      (within !== drop || !x.closest('.mdrop.sub')));
  }

  // openSub opens a menu's submenu beside the item that names it (or, with
  // none, closes any that is open). It is placed on the page, since the menu
  // it opens from scrolls and would clip it.
  function openSub(item, focusFirst) {
    document.querySelectorAll('#menubar .msub > .mi').forEach((b) => {
      const on = b === item;
      const sub = b.nextElementSibling;
      b.setAttribute('aria-expanded', String(on));
      sub.hidden = !on;
      if (!on) return;
      const r = b.getBoundingClientRect();
      sub.style.left = Math.min(r.right + 4, window.innerWidth - sub.offsetWidth - 8) + 'px';
      sub.style.top = r.top - 4 + 'px';
      if (focusFirst) {
        const first = sub.querySelector('.mi');
        if (first) first.focus();
      }
    });
  }

  // menuKey moves in an open menu: up and down between its items, left and
  // right to the next menu, Esc to close it. It answers whether it took
  // the key.
  function menuKey(ev) {
    const name = openMenuName();
    if (!name) return false;
    const tops = [...document.querySelectorAll('#menubar .mtop')];
    const at = tops.findIndex((b) => b.dataset.menu === name);
    const drop = tops[at].nextElementSibling;
    const tag = (ev.target && ev.target.tagName) || '';
    if (ev.key === 'Escape') {
      openMenu('');
      tops[at].focus();
      return true;
    }
    // a list or a number in a menu keeps its own arrow keys
    if (['SELECT', 'INPUT'].includes(tag) && ev.target.type !== 'checkbox') return false;
    if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
      const items = menuItems(drop);
      if (!items.length) return true;
      const i = items.indexOf(document.activeElement);
      const next = ev.key === 'ArrowDown' ? (i + 1) % items.length : (i <= 0 ? items.length - 1 : i - 1);
      items[next].focus();
      return true;
    }
    // right opens a submenu, and left goes back out of it
    const active = document.activeElement;
    if (ev.key === 'ArrowRight' && active && active.matches('.msub > .mi')) {
      openSub(active, true);
      return true;
    }
    if (ev.key === 'ArrowLeft' && active && active.closest('.mdrop.sub')) {
      const item = active.closest('.msub').querySelector(':scope > .mi');
      openSub(null);
      item.focus();
      return true;
    }
    if (ev.key === 'ArrowLeft' || ev.key === 'ArrowRight') {
      const next = tops[(at + (ev.key === 'ArrowRight' ? 1 : tops.length - 1)) % tops.length];
      openMenu(next.dataset.menu, true);
      return true;
    }
    return false;
  }

  // renderChartItems lists the charts in the Chart menu, the one drawn
  // marked
  function renderChartItems() {
    const box = $('chartItems');
    box.replaceChildren();
    Object.entries(CHART_NAMES).forEach(([kind, name]) => {
      const b = el('button', name, 'mi');
      b.type = 'button';
      b.setAttribute('role', 'menuitem');
      b.dataset.chart = kind;
      if (!$('chartPane').hidden && state.chart === kind) b.classList.add('on');
      box.append(b);
    });
    $('chartCloseItem').disabled = $('chartPane').hidden;
  }

  // renderGoTarget names the asset the Go menu's whole views are of
  function renderGoTarget() {
    const id = state.selected || state.focus;
    const n = id ? cy.getElementById(id) : null;
    $('goTarget').textContent = n && n.nonempty() ? n.data('label') : 'the focus';
    const real = !!id && !id.startsWith(GROUP) && !id.startsWith(INFRA);
    $('goFootprint').disabled = !real;
    $('goHosting').disabled = !real;
    $('goAddress').disabled = !real || !(n && n.nonempty() && n.data('type') === 'StreetAddress');
    $('goBack').disabled = state.trail.length < 2;
  }

  // goBack makes the focus before this one the focus again
  function goBack() {
    if (state.trail.length < 2) return Promise.resolve();
    state.trail.pop();
    return focus(state.trail[state.trail.length - 1]);
  }

  // WINDOWS are the overlays' windows, by name, as View > Overlays and the
  // Window menu list them (data-win), each with the overlay that opening it
  // draws: the review window draws the proposals and the attack paths window
  // the paths. The signals window draws nothing until one is chosen in it,
  // and the reconcile window nothing until a file is opened.
  const WINDOWS = {
    review: { win: 'reviewWin', draws: 'ovProposals' },
    signals: { win: 'signalsWin', draws: '' },
    attack: { win: 'attackWin', draws: 'ovAttack' },
    reconcile: { win: 'reconcileWin', draws: '' },
  };

  // showWindow opens or closes an overlay's window. Closing one leaves what
  // it drew in the drawing.
  function showWindow(name, open) {
    const w = WINDOWS[name];
    const win = $(w.win);
    win.hidden = !open;
    markWindow(name);
    if (!open) return;
    placeWindow(win);
    frontWindow(win);
    if (w.draws && !$(w.draws).checked) {
      $(w.draws).checked = true;
      $(w.draws).dispatchEvent(new Event('change'));
    }
  }

  // markWindow ticks the window's items in the menus when it is open
  function markWindow(name) {
    const open = !$(WINDOWS[name].win).hidden;
    document.querySelectorAll('[data-win="' + name + '"]').forEach((b) => b.setAttribute('aria-checked', String(open)));
  }

  // frontWindow puts a window over the other windows
  function frontWindow(win) {
    document.querySelectorAll('#stage > .win').forEach((w) => w.classList.toggle('front', w === win));
  }

  // reviewWindow opens or closes the review window; opening it draws the
  // proposals awaiting a decision.
  function reviewWindow(open) { showWindow('review', open); }

  // diffKind is the ring of one difference, or '' for one that has no
  // asset Amass holds to ring.
  function diffKind(r) {
    if (!r.assetID) return '';
    if (r.reason === 'dangling_address') return 'dangling';
    if (r.difference === 'disagreement') return 'disagree';
    return r.difference === 'unknown_to_inventory' ? 'unknown' : '';
  }

  // diffMarks are the asset IDs of the file opened, each with its most
  // pressing ring.
  function diffMarks(records) {
    const order = Object.keys(DIFF_RINGS);
    const marks = new Map();
    records.forEach((r) => {
      const kind = diffKind(r);
      if (!kind) return;
      const had = marks.get(r.assetID);
      if (!had || order.indexOf(kind) < order.indexOf(had)) marks.set(r.assetID, kind);
    });
    return marks;
  }

  // applyDiffTo rings one drawn asset when the file opened names it and
  // the rings are on.
  function applyDiffTo(n) {
    const kind = state.diffs && state.diffRings && state.diffs.marks ? state.diffs.marks.get(n.id()) : '';
    Object.keys(DIFF_RINGS).forEach((k) => n.toggleClass('diff' + k, kind === k));
  }

  // applyDiffs rings the whole drawing, and says how many it ringed.
  function applyDiffs() {
    cy.nodes().forEach(applyDiffTo);
    const ringed = Object.keys(DIFF_RINGS).reduce((sum, k) => sum + cy.nodes('.diff' + k).length, 0);
    const marks = state.diffs && state.diffs.marks ? state.diffs.marks.size : 0;
    schedule3D();
    $('diffDrawn').textContent = !marks ? '' : !state.diffRings ? 'Rings are off.' :
      nouns(ringed, 'asset', 'assets') + ' of ' + marks.toLocaleString() + ' in the drawing ' +
      (ringed === 1 ? 'is' : 'are') + ' ringed; click a difference to draw its asset.';
  }

  // nouns counts n of something, in the singular or the plural
  function nouns(n, one, many) { return n.toLocaleString() + ' ' + (n === 1 ? one : many); }

  // DIFFS_SHOWN bounds the differences listed under one heading; a click on
  // the heading still lights all of them.
  const DIFFS_SHOWN = 300;

  // openDifferences reads a file amass reconcile -o wrote, here in the page,
  // and lists its differences in the reconcile window. Nothing is sent or
  // kept: the file is forgotten with the page.
  async function openDifferences(file) {
    showWindow('reconcile', true);
    $('diffNote').textContent = 'Reading ' + file.name + '…';
    if (!window.AmassDiffs) await loadScript('explorerdiffs.js', 'the reconcile window');
    let got;
    try {
      got = window.AmassDiffs.parse(await file.text());
    } catch (err) {
      state.diffs = null;
      renderDiffs();
      applyDiffs();
      $('diffNote').textContent = file.name + ' could not be read: ' + err.message + '.';
      return;
    }
    state.diffs = Object.assign({ name: file.name, marks: diffMarks(got.records) }, got);
    renderDiffs();
    applyDiffs();
  }

  // renderDiffs lists the differences of the file opened, under a heading for
  // each kind; a click on one draws its asset and shows it, and a click on a
  // heading lights them all.
  function renderDiffs() {
    const list = $('diffList');
    list.replaceChildren();
    const d = state.diffs;
    if (!d) {
      $('diffNote').textContent = 'No file is open.';
      return;
    }
    if (!d.records.length) {
      $('diffNote').textContent = d.other ? d.name + ' holds no differences' +
        (d.otherSchema ? ': its records are ' + d.otherSchema : '') + '. Open a file amass reconcile -o wrote.' :
        d.name + ' holds no differences.';
      return;
    }
    const subjects = [...new Set(d.records.map((r) => r.subject).filter(Boolean))];
    let note = d.name + ': ' + nouns(d.records.length, 'difference', 'differences') +
      (subjects.length === 1 ? ' for ' + subjects[0] : '');
    if (d.skipped || d.other) note += '; ' + nouns(d.skipped + d.other, 'line', 'lines') + ' not read';
    $('diffNote').textContent = note + '.';
    window.AmassDiffs.groups(d.records).forEach((g) => {
      const ids = g.records.map((r) => r.assetID).filter(Boolean);
      const head = el('li', null, 'head');
      const hb = el('button', g.heading, 'link');
      hb.type = 'button';
      hb.disabled = !ids.length;
      hb.title = ids.length ? 'Light the ones Amass holds, and dim the rest' : 'Amass holds none of these';
      hb.addEventListener('click', () => pickFromChart(ids, g.heading, 'the differences').catch(showError));
      const kinds = new Set(g.records.map(diffKind).filter(Boolean));
      kinds.forEach((k) => {
        const ring = el('span', null, 'ring dashed');
        ring.style.borderColor = DIFF_RINGS[k].color;
        ring.title = 'Ringed in the drawing: ' + DIFF_RINGS[k].label;
        head.append(ring);
      });
      head.append(hb, el('span', g.records.length.toLocaleString(), 'count'));
      list.append(head);
      g.records.slice(0, DIFFS_SHOWN).forEach((r) => {
        const li = el('li', null, 'diff');
        li.dataset.difference = r.difference;
        const name = r.assetID ? el('button', r.asset, 'link') : el('span', r.asset);
        if (r.assetID) {
          name.type = 'button';
          name.title = 'Draw it and show its details';
          name.addEventListener('click', () => pickFromChart([r.assetID], r.asset, 'the differences').catch(showError));
        } else {
          name.title = 'Amass holds nothing by this name to draw';
        }
        const body = el('div');
        body.append(name, el('span', ' ' + (r.kind || r.assetType), 'muted'));
        const why = window.AmassDiffs.why(r);
        if (why) body.append(el('div', why, 'muted why'));
        li.append(body);
        list.append(li);
      });
      if (g.records.length > DIFFS_SHOWN) {
        list.append(el('li', 'and ' + (g.records.length - DIFFS_SHOWN).toLocaleString() + ' more', 'empty'));
      }
    });
  }

  // placeWindow keeps a window where it was last dragged to, inside the
  // drawing
  function placeWindow(win) {
    const at = windowPlace(win);
    const stage = $('stage').getBoundingClientRect();
    if (Number.isFinite(at.left) && Number.isFinite(at.top)) {
      win.style.left = Math.max(0, Math.min(at.left, stage.width - 120)) + 'px';
      win.style.top = Math.max(0, Math.min(at.top, stage.height - 60)) + 'px';
    }
    // the size it was given, within the drawing; the CSS keeps it in bounds
    if (Number.isFinite(at.width) && Number.isFinite(at.height)) {
      win.style.width = Math.max(WIN_MIN.width, at.width) + 'px';
      win.style.height = Math.max(WIN_MIN.height, at.height) + 'px';
    }
  }

  // WIN_MIN is the smallest a window may be made (explorer.css agrees)
  const WIN_MIN = { width: 280, height: 160 };

  // windowPlace is where a window was left and the size it was given, as the
  // browser keeps them: left, top, width and height, each when known.
  function windowPlace(win) {
    try {
      return JSON.parse(localStorage.getItem('amass-explorer-window-' + win.id) || 'null') || {};
    } catch (err) {
      return {};
    }
  }

  // keepWindow keeps what changed about a window (its place or its size)
  // with the rest of what is kept for it.
  function keepWindow(win, what) {
    try {
      localStorage.setItem('amass-explorer-window-' + win.id, JSON.stringify(Object.assign(windowPlace(win), what)));
    } catch (err) {
      // the window keeps its place and size until the page is left
    }
  }

  // resizeWindow gives a window a grip in its lower right corner that
  // resizes it, keeps the size it is given, and a double click on its bar
  // gives it back its own size. The grip is the page's own, not the
  // browser's resize corner, which a rounded window does not show alike in
  // every browser.
  function resizeWindow(win) {
    let timer = 0;
    const grip = el('div', null, 'wingrip');
    grip.title = 'Drag to resize; double-click the title bar to restore its size';
    win.append(grip);
    grip.addEventListener('pointerdown', (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      const stage = $('stage').getBoundingClientRect();
      const start = win.getBoundingClientRect();
      const move = (e) => {
        const width = Math.max(WIN_MIN.width, Math.min(e.clientX - start.left, stage.right - start.left - 12));
        const height = Math.max(WIN_MIN.height, Math.min(e.clientY - start.top, stage.bottom - start.top - 12));
        win.style.width = width + 'px';
        win.style.height = height + 'px';
      };
      const up = () => {
        window.removeEventListener('pointermove', move);
        window.removeEventListener('pointerup', up);
        clearTimeout(timer);
        if (win.style.width && win.style.height) keepWindow(win, { width: win.offsetWidth, height: win.offsetHeight });
      };
      window.addEventListener('pointermove', move);
      window.addEventListener('pointerup', up);
    });
    new ResizeObserver(() => {
      // only a size the user gave it is kept
      if (win.hidden || !win.style.width || !win.style.height) return;
      clearTimeout(timer);
      timer = setTimeout(() => {
        if (win.style.width && win.style.height) keepWindow(win, { width: win.offsetWidth, height: win.offsetHeight });
      }, 200);
    }).observe(win);
    win.querySelector('.winbar').addEventListener('dblclick', (ev) => {
      if (ev.target.closest('button')) return;
      clearTimeout(timer);
      win.style.width = '';
      win.style.height = '';
      const at = windowPlace(win);
      delete at.width;
      delete at.height;
      try {
        localStorage.setItem('amass-explorer-window-' + win.id, JSON.stringify(at));
      } catch (err) {
        // nothing was kept
      }
    });
  }

  // dragWindow lets a window be moved by its title bar
  function dragWindow(win) {
    const bar = win.querySelector('.winbar');
    bar.addEventListener('pointerdown', (ev) => {
      if (ev.target.closest('button')) return;
      ev.preventDefault();
      const stage = $('stage').getBoundingClientRect();
      const start = win.getBoundingClientRect();
      const dx = ev.clientX - start.left;
      const dy = ev.clientY - start.top;
      const move = (e) => {
        const left = Math.max(0, Math.min(e.clientX - dx - stage.left, stage.width - 120));
        const top = Math.max(0, Math.min(e.clientY - dy - stage.top, stage.height - 40));
        win.style.left = left + 'px';
        win.style.top = top + 'px';
      };
      const up = () => {
        window.removeEventListener('pointermove', move);
        window.removeEventListener('pointerup', up);
        keepWindow(win, { left: parseFloat(win.style.left) || 0, top: parseFloat(win.style.top) || 0 });
      };
      window.addEventListener('pointermove', move);
      window.addEventListener('pointerup', up);
    });
  }

  // reviewMove makes a proposal the current one in the review window: the
  // one the keys act on.
  function reviewMove(id) {
    state.reviewAt = id;
    document.querySelectorAll('#proposalList li').forEach((li) => {
      li.classList.toggle('current', li.dataset.proposal === id);
      if (li.dataset.proposal === id) li.scrollIntoView({ block: 'nearest' });
    });
  }

  // reviewStep moves to the next (or, back, the previous) proposal in the
  // list and shows it in full.
  function reviewStep(back) {
    const list = shownProposals();
    if (!list.length) return;
    const i = list.findIndex((p) => p.id === state.reviewAt);
    let next;
    if (i < 0) next = back ? list.length - 1 : 0;
    else next = back ? Math.max(0, i - 1) : Math.min(list.length - 1, i + 1);
    reviewMove(list[next].id);
    showProposal(list[next].id);
  }

  // reviewDecide asks to approve or reject the current proposal, with its
  // own Approve or Reject in the details, so it asks what they ask and
  // nothing is decided until Confirm.
  async function reviewDecide(decision) {
    if (!(state.review && state.review.can_decide)) return;
    const id = state.reviewAt || (shownProposals()[0] || {}).id;
    if (!id) return;
    reviewMove(id);
    const find = () => [...document.querySelectorAll('#details .decide')].find((d) => d.dataset.proposal === id);
    if (!find()) await showProposal(id);
    const box = find();
    if (!box) return;
    const want = decision === 'approve' ? 'Approve…' : 'Reject…';
    const b = [...box.querySelectorAll('.actions button')].find((x) => x.textContent === want);
    if (b) b.click();
  }

  // menuShortcut answers a key outside the menus: Alt and a menu's letter
  // opens it, and the single keys act at once. It answers whether it took
  // the key.
  function menuShortcut(ev) {
    const tops = { KeyF: 'file', KeyV: 'view', KeyC: 'chart', KeyG: 'go', KeyW: 'window', KeyH: 'help' };
    if (ev.altKey && !ev.metaKey && !ev.ctrlKey && tops[ev.code]) {
      openMenu(openMenuName() === tops[ev.code] ? '' : tops[ev.code], true);
      return true;
    }
    if (ev.metaKey || ev.ctrlKey || ev.altKey) return false;
    const reviewing = !$('reviewWin').hidden;
    switch (ev.key) {
      case 'd':
        $(state.dims === 3 ? 'dims2' : 'dims3').click();
        return true;
      case 'l':
        $('popLabels').click();
        return true;
      case 'r':
        reviewWindow($('reviewWin').hidden);
        return true;
      case 'g':
        showWindow('signals', $('signalsWin').hidden);
        return true;
      case 'p':
        showWindow('attack', $('attackWin').hidden);
        return true;
      case 'i':
        showWindow('reconcile', $('reconcileWin').hidden);
        return true;
      case 'b':
        goBack().catch(showError);
        return true;
      case '[':
        $('togglePanel').click();
        return true;
      case ']':
        $('toggleDetails').click();
        return true;
      case 'j':
      case 's':
        if (!reviewing) return false;
        reviewStep(false);
        return true;
      case 'k':
        if (!reviewing) return false;
        reviewStep(true);
        return true;
      case 'a':
      case 'x':
        if (!reviewing) return false;
        reviewDecide(ev.key === 'a' ? 'approve' : 'reject').catch(showError);
        return true;
      default:
        return false;
    }
  }

  // wireMenus makes the menu bar work: a click opens a menu, a second
  // closes it, and pointing at another while one is open opens that one.
  // Choosing an item closes the menu; a setting in View leaves it open.
  function wireMenus() {
    document.querySelectorAll('#menubar .mtop').forEach((b) => {
      // the click that follows pointing at a menu, which opened it, keeps
      // it open, however long the hand took; the next one closes it
      b.addEventListener('click', () => {
        const pointed = b.dataset.pointed === '1';
        delete b.dataset.pointed;
        const open = b.getAttribute('aria-expanded') === 'true' && !pointed;
        openMenu(open ? '' : b.dataset.menu, b.matches(':focus-visible'));
      });
      b.addEventListener('pointerenter', () => {
        if (!openMenuName() || openMenuName() === b.dataset.menu) return;
        openMenu(b.dataset.menu);
        b.dataset.pointed = '1';
      });
    });
    document.addEventListener('pointerdown', (ev) => {
      if (openMenuName() && !ev.target.closest('#menubar')) openMenu('');
    });
    $('menubar').addEventListener('click', (ev) => {
      const item = ev.target.closest('.mdrop .mi, .mdrop button.link');
      if (item && !item.disabled && !item.matches('.msub > .mi')) setTimeout(() => openMenu(''), 0);
    });
    document.querySelectorAll('[data-export]').forEach((b) => b.addEventListener('click', () =>
      exportWindow(b.dataset.export).catch(showError)));
    $('copyLink').addEventListener('click', async () => {
      const note = $('copyNote');
      const link = location.origin + base + location.hash;
      try {
        await navigator.clipboard.writeText(link);
        note.textContent = 'Copied.';
      } catch (err) {
        note.textContent = link;
      }
      note.hidden = false;
      setTimeout(() => { note.hidden = true; }, 4000);
    });
    $('copyLink').addEventListener('click', (ev) => ev.stopPropagation(), true);
    $('chartItems').addEventListener('click', (ev) => {
      const b = ev.target.closest('[data-chart]');
      if (b) drawChart(b.dataset.chart).catch(showError);
    });
    $('chartCloseItem').addEventListener('click', closeChart);
    $('goBack').addEventListener('click', () => goBack().catch(showError));
    $('goFootprint').addEventListener('click', () => footprint(state.selected || state.focus).catch(showError));
    $('goHosting').addEventListener('click', () => infrastructure(state.selected || state.focus).catch(showError));
    $('goAddress').addEventListener('click', () => addressFill(state.selected || state.focus).catch(showError));
    document.querySelectorAll('#menubar [data-win]').forEach((b) => b.addEventListener('click', () =>
      showWindow(b.dataset.win, $(WINDOWS[b.dataset.win].win).hidden)));
    document.querySelectorAll('#menubar .msub > .mi').forEach((b) => {
      // a click opens it (pointing at it may have opened it already)
      b.addEventListener('click', () => openSub(b, b.matches(':focus-visible')));
      b.addEventListener('pointerenter', () => openSub(b));
    });
    // pointing at another item of the menu closes the submenu
    document.querySelectorAll('#menubar .mdrop:not(.sub)').forEach((d) => d.addEventListener('pointerover', (ev) => {
      const item = ev.target.closest('.mi, .mrow');
      if (item && !item.closest('.msub')) openSub(null);
    }));
    $('openDiffs').addEventListener('click', () => $('diffFile').click());
    $('diffOpen').addEventListener('click', () => $('diffFile').click());
    $('diffRing').addEventListener('change', () => {
      state.diffRings = $('diffRing').checked;
      applyDiffs();
    });
    $('diffFile').addEventListener('change', () => {
      const file = $('diffFile').files[0];
      $('diffFile').value = '';
      if (file) openDifferences(file).catch(showError);
    });
    $('winPanel').addEventListener('click', () => $('togglePanel').click());
    $('winDetails').addEventListener('click', () => $('toggleDetails').click());
    $('helpItem').addEventListener('click', () => { $('help').hidden = false; });
    $('keysItem').addEventListener('click', () => {
      $('help').hidden = false;
      $('keysHead').scrollIntoView({ block: 'start' });
    });
    $('viewKeyClose').addEventListener('click', () => { $('viewKey').hidden = true; });
    Object.entries(WINDOWS).forEach(([name, w]) => {
      const win = $(w.win);
      $(name + 'Close').addEventListener('click', () => showWindow(name, false));
      win.addEventListener('pointerdown', () => frontWindow(win));
      dragWindow(win);
      resizeWindow(win);
    });
    // the reconcile window says when no file is open
    renderDiffs();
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
    const line = el('div');
    line.append(swatch(n.data('color')));
    line.firstChild.style.display = 'inline-block';
    line.firstChild.style.marginRight = '.35rem';
    line.append(document.createTextNode(n.data('label')));
    f.append(line, el('div', n.data('type'), 'muted'));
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
    state.selectedEdge = '';
    mark3D();
    touch(id);
    if (charts && lastChart) charts.mark([id]);
    if (id.startsWith(GROUP)) {
      renderGroup(id);
      return;
    }
    if (id.startsWith(INFRA)) {
      const n = cy.getElementById(id);
      const box = $('details');
      box.replaceChildren(el('h2', n.nonempty() ? n.data('label') : id), el('div', n.data('type') || '', 'muted'),
        el('p', 'The network lens names this ' + (LAYER_NAMES[n.data('layer')] || 'asset') +
          ', and the database holds no asset for it.', 'hint'));
      if (n.data('party')) box.append(el('p', 'Hosted by: ' + n.data('party')));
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
    targetOn(id);
  }

  // renderGroup says what a group stands for and opens it.
  function renderGroup(id) {
    const g = cy.getElementById(id);
    const box = $('details');
    if (g.empty()) return;
    const of = cy.getElementById(g.data('of'));
    const name = of.nonempty() ? of.data('label') : g.data('of');
    box.replaceChildren(el('h2', g.data('count').toLocaleString() + ' ' + g.data('type')), el('div', 'Not drawn yet', 'muted'),
      el('p', 'These ' + g.data('type') + ' assets are linked to ' + name + '. They are summarised so the drawing ' +
        'stays readable. Look inside to see them one by one and choose which to bring out, or bring them in ' +
        'a page at a time (double-clicking the group does that too).', 'hint'));
    const actions = el('div', null, 'actions');
    const look = el('button', 'Look inside', 'primary');
    look.type = 'button';
    look.title = 'See these assets one by one, and choose which to bring out';
    look.addEventListener('click', () => enterGroup(id).catch(showError));
    actions.append(look);
    const open = el('button', 'Bring in the next ' + Math.min(GROUP_PAGE, g.data('count')).toLocaleString());
    open.type = 'button';
    open.addEventListener('click', () => openGroup(id).then(() => {
      if (cy.getElementById(id).nonempty()) renderGroup(id);
    }).catch(showError));
    const back = el('button', 'Select ' + name);
    back.type = 'button';
    back.addEventListener('click', () => { cy.getElementById(g.data('of')).select(); select(g.data('of')); });
    const drop = el('button', 'Remove the group');
    drop.type = 'button';
    drop.addEventListener('click', () => { cy.remove(cy.getElementById(id)); box.replaceChildren(); updateShown(); });
    actions.append(open, back, drop);
    box.append(actions);
  }

  // drawnRelations lists the relations drawn to and from an asset, each a
  // link to its details, which is easier than finding a thin line.
  function drawnRelations(box, id) {
    const n = cy.getElementById(id);
    if (n.empty()) return;
    const edges = n.connectedEdges().not('.hidden, .groupedge');
    if (edges.empty()) return;
    const det = el('details', null, 'drawnrels');
    det.open = edges.length <= 12;
    det.append(el('summary', 'Drawn relations (' + edges.length.toLocaleString() + ')'));
    const ul = el('ul', null, 'rels');
    edges.sort((x, y) => String(x.data('label')).localeCompare(String(y.data('label')))).slice(0, 200).forEach((e) => {
      const out = e.data('source') === id;
      const other = cy.getElementById(out ? e.data('target') : e.data('source'));
      const li = el('li');
      const b = el('button', null, 'link');
      b.type = 'button';
      b.append(el('span', (out ? '→ ' : '← ') + (e.data('label') || 'relation'), 'rel'),
        document.createTextNode(' ' + (other.nonempty() ? other.data('label') || other.id() : '')));
      b.title = 'Show this relation\'s details';
      b.addEventListener('mouseenter', () => setHoverFromList(e));
      b.addEventListener('mouseleave', () => setHoverFromList(null));
      b.addEventListener('click', () => pickEdge(e));
      li.append(b);
      ul.append(li);
    });
    if (edges.length > 200) ul.append(el('li', 'and ' + (edges.length - 200).toLocaleString() + ' more', 'muted'));
    det.append(ul);
    box.append(det);
  }

  function setHoverFromList(e) {
    cy.edges('.hover').removeClass('hover');
    if (e && e.inside()) e.addClass('hover');
  }

  function renderDetails(d) {
    const box = $('details');
    box.replaceChildren();
    const a = d.asset;
    box.append(el('h2', a.label), el('div', a.type + ' · ' + a.id, 'muted'));
    const drawn = cy.getElementById(a.id);
    if (drawn.nonempty() && drawn.data('party')) {
      box.append(el('div', (LAYER_NAMES[drawn.data('layer')] || '') + ' · hosted by ' +
        drawn.data('party'), 'muted'));
    }

    const actions = el('div', null, 'actions');
    const button = (text, fn) => {
      const b = el('button', text);
      b.type = 'button';
      b.addEventListener('click', () => Promise.resolve(fn()).catch(showError));
      actions.append(b);
    };
    if (state.inside) {
      const s = state.inside;
      if (a.id !== s.of && s.nodes.has(a.id)) {
        button(s.chosen.has(a.id) ? 'Leave it in the group' : 'Bring out when leaving', () => {
          toggleChosen(a.id);
          renderDetails(d);
        });
        actions.lastChild.className = 'primary';
        button('Leave and focus', async () => {
          if (!s.chosen.has(a.id)) toggleChosen(a.id);
          await leaveGroup();
          await focus(a.id);
        });
      }
      button('Leave the group', () => leaveGroup());
      box.append(actions);
      box.append(ownerBlock(a, d.ownership || {}, d.hosting || {}));
      if (d.screenshot) box.append(screenshotBlock(a, d.screenshot));
      if (d.declared) box.append(declaredBlock(d.declared));
      renderProperties(box, d, a);
      return;
    }
    button('Bring in neighbours', () => expand(a.id));
    actions.lastChild.className = 'primary';
    // the drawing changes after the details are written, so what it brought
    // in is counted when the button is pressed
    button('Put back', () => {
      const gone = putAway(a.id);
      const b = [...actions.children].find((x) => x.dataset.putaway);
      if (b) b.textContent = gone ? 'Put away ' + gone.toLocaleString() : 'Nothing it brought in is drawn';
    });
    actions.lastChild.dataset.putaway = '1';
    actions.lastChild.title = 'Remove the assets this one brought into the drawing, and what they brought in (Shift-double-click)';
    button('Make focus', () => focus(a.id));
    button('What it controls', () => footprint(a.id));
    button('Hosting', () => infrastructure(a.id));
    if (a.type === 'StreetAddress') button('At this address', () => addressFill(a.id));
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
      pruneGroups();
      renderPins();
      updateShown();
      renderOwners();
    });
    box.append(actions);

    box.append(ownerBlock(a, d.ownership || {}, d.hosting || {}));
    box.append(problemsBlock(a));
    if (d.screenshot) box.append(screenshotBlock(a, d.screenshot));
    if (d.declared) box.append(declaredBlock(d.declared));
    if (d.whereabouts) box.append(whereaboutsBlock(d.whereabouts));
    if (d.organizations) box.append(relatedBlock(d));
    if (d.registrant_group) box.append(registrantGroupBlock(d.registrant_group));
    drawnRelations(box, a.id);
    const found = state.findings.get(a.id) || [];
    if (found.length) {
      box.append(el('h3', 'Signals'));
      found.forEach(({ family, f }) => {
        const name = FAMILIES.find(([x]) => x === family)[1];
        box.append(el('div', name + ' of ' + (state.signalViews[family] ? state.signalViews[family].org.label : ''), 'muted'),
          findingBlock(family, f));
      });
    }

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

    renderProperties(box, d, a);
  }

  // ---- a relation's details ----

  // endLink names one end of a relation: clicking it selects that asset.
  function endLink(id, label, type) {
    const b = el('button', label || id, 'link');
    b.type = 'button';
    b.title = (type ? type + ': ' : '') + 'select it';
    b.addEventListener('click', () => {
      const n = cy.getElementById(id);
      cy.elements().unselect();
      if (n.nonempty()) n.select();
      select(id).catch(showError);
    });
    return b;
  }

  // relationHead is a relation's label, and the assets it joins.
  function relationHead(box, label, kind, from, to) {
    box.replaceChildren(el('h2', label), el('div', kind, 'muted'));
    const ends = el('table');
    const row = (k, node) => {
      const tr = el('tr');
      const td = el('td');
      td.append(endLink(node.id, node.label, node.type));
      if (node.type) td.append(el('span', ' · ' + node.type, 'muted'));
      tr.append(el('td', k), td);
      ends.append(tr);
    };
    row('from', from);
    row('to', to);
    box.append(ends);
  }

  function endOf(id) {
    const n = cy.getElementById(id);
    return n.nonempty() ? { id, label: n.data('label'), type: n.data('type') } : { id, label: id };
  }

  // selectEdge shows what a relation is: a stored relation's properties and
  // evidence, from the database; a signal or a view's relation, from what
  // drew it.
  let edgeSeq = 0;
  async function selectEdge(edge) {
    const box = $('details');
    const id = edge.id();
    const label = edge.data('label');
    const from = endOf(edge.data('source'));
    const to = endOf(edge.data('target'));
    state.selected = '';
    if (edge.hasClass('groupedge')) {
      select(edge.data('target'));
      return;
    }
    state.selectedEdge = id;
    mark3D();
    if (edge.hasClass('signal')) {
      state.selectedEdge = id;
      const sv = state.signalEdges.get(id);
      if (sv) spotFinding(sv.family, sv.f, sv.nid, true);
      await renderSignal(edge);
      return;
    }
    if (edge.hasClass('proposal')) {
      state.selectedEdge = id;
      await renderProposal(edge);
      return;
    }
    if (edge.hasClass('attack')) {
      state.selectedEdge = id;
      spotPath(edge.data('path'), true);
      renderAttackStep(edge);
      return;
    }
    if (edge.hasClass('listedat')) {
      relationHead(box, label, 'Drawn by the address view', from, to);
      box.append(el('p', (edge.data('via') === 'address_edge' ? 'An address relation of the organization' :
        'A contact record ties the organization to the address') +
        (edge.data('sources') ? ', recorded by ' + edge.data('sources') : '') + '. It is not one stored relation.',
      'hint'));
      return;
    }
    if (edge.hasClass('derived')) {
      relationHead(box, label, 'Drawn by the hosting view', from, to);
      box.append(el('p', 'Not one stored relation: the hosting view draws it for the stored relations ' +
        (edge.data('title') ? edge.data('title') : 'between them') + '.', 'hint'));
      return;
    }
    if (edge.hasClass('hosting')) {
      relationHead(box, label, 'Relation', from, to);
      box.append(el('p', 'Stored as ' + (edge.data('title') || label) + ', from ' + from.label + ' to ' + to.label +
        '.', 'hint'));
      return;
    }
    if (!id.startsWith('rel:')) {
      relationHead(box, label, 'Relation', from, to);
      return;
    }
    relationHead(box, label, 'Relation', from, to);
    box.append(el('p', 'Reading the relation…', 'hint'));
    // a later click wins over an answer still on its way
    const seq = ++edgeSeq;
    state.selectedEdge = id;
    let d;
    try {
      d = await api('relation', { id: id.slice(4), from: from.id, label }, true);
    } catch (err) {
      if (seq === edgeSeq && state.selectedEdge === id) box.append(el('p', String(err.message || err), 'error'));
      return;
    }
    if (seq !== edgeSeq || state.selectedEdge !== id) return;
    const rel = d.relation || {};
    relationHead(box, rel.label || label, 'Relation' + (rel.type ? ' · ' + rel.type : ''),
      { id: d.from.id, label: d.from.label, type: d.from.type }, { id: d.to.id, label: d.to.label, type: d.to.type });
    if (rel.detail) box.append(el('p', rel.detail, 'hint'));
    renderProperties(box, d);
  }

  // renderProperties lists an asset's properties, sources and evidence.
  function renderProperties(box, d) {
    box.append(el('h3', 'Properties'));
    const props = el('table');
    if (!flatten(d.properties, '').length) {
      const tr = el('tr');
      tr.append(el('td', 'none'), el('td', 'nothing more is stored'));
      props.append(tr);
    }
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
        const cell = el('td');
        const fields = ev.property ? flatten(ev.property, '') : [];
        if (!fields.length) cell.textContent = ev.kind;
        fields.forEach(([k, v]) => cell.append(el('div', k + ': ' + v)));
        tr.append(el('td', ev.source || ev.kind), cell);
        t.append(tr);
      });
      det.append(t);
      box.append(det);
    }
  }

  // declaredBlock shows what a crawled page says of its publisher: the
  // components its status page reports and the subprocessors its list
  // names; or, for an organization, the pages that name it as a
  // subprocessor. Each named asset selects it.
  function declaredBlock(dec) {
    const div = el('div', null, 'declared');
    const list = (title, items, item) => {
      if (!items || !items.length) return;
      div.append(el('h3', title));
      const ul = el('ul');
      items.forEach((x) => {
        const li = el('li');
        li.append(item(x));
        ul.append(li);
      });
      div.append(ul);
    };
    list('Status page components', dec.status_components, (c) => document.createTextNode(c));
    list('Subprocessors this page names', dec.subprocessors, (p) => endLink(p.id, p.label, 'Organization'));
    list('Pages that name it as a subprocessor', dec.named_by, (p) => endLink(p.id, p.label, 'URL'));
    if (dec.more) div.append(el('div', 'Only the first ' + (dec.subprocessors || dec.named_by || []).length + ' are listed.', 'muted'));
    return div;
  }

  // screenshotBlock shows the image a browser took of a crawled page: the
  // top of it, and a link that opens the whole image in a new tab. The
  // server names the image by the page; the file's name in the address only
  // keeps an older image of the page from being shown in a newer one's place.
  function screenshotBlock(a, shot) {
    const div = el('div', null, 'screenshot');
    div.append(el('h3', 'Screenshot'));
    const src = base + '/api/screenshot?id=' + encodeURIComponent(a.id) + '&v=' + encodeURIComponent(shot.file || '');
    const link = el('a');
    link.href = src;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    link.title = 'Open the whole image in a new tab';
    const img = el('img');
    img.alt = 'Screenshot of ' + a.label;
    // an image that is no longer there leaves no broken frame behind
    img.addEventListener('error', () => div.remove());
    img.src = src;
    link.append(img);
    div.append(link);
    if (shot.taken) div.append(el('div', 'Taken ' + new Date(shot.taken).toLocaleString(), 'muted'));
    return div;
  }

  // whereaboutsBlock says where the sources place an IP address: the
  // countries they state, the network owner's geofeed among them, and the
  // positions stored, each with its sources; countries that differ are
  // marked as a disagreement
  function whereaboutsBlock(w) {
    const div = el('div', null, 'whereabouts' + (w.disagree ? ' disagree' : ''));
    div.append(el('h3', 'Where it is'));
    if (w.summary) div.append(el('div', w.summary, 'summary'));
    const t = el('table');
    (w.countries || []).forEach((c) => {
      const tr = el('tr', null, 'country');
      const src = el('td', (c.sources || []).join(', '));
      // the feed's URL is the registry's text: only an HTTPS link is made
      if (c.geofeed && c.geofeed.startsWith('https://')) {
        const link = el('a', 'geofeed');
        link.href = c.geofeed;
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        src.append(' (', link, ')');
      }
      tr.append(el('td', c.country), src);
      t.append(tr);
    });
    (w.positions || []).forEach((p) => {
      const tr = el('tr', null, 'position');
      const where = p.latitude.toFixed(4) + ', ' + p.longitude.toFixed(4) +
        (p.uncertainty ? ' ±' + Math.round(p.uncertainty / 1000) + ' km' : '');
      tr.append(el('td', where), el('td', (p.sources || []).join(', ')));
      t.append(tr);
    });
    div.append(t);
    return div;
  }

  function ownerBlock(a, o, hosting) {
    const div = el('div', null, 'owner');
    if (o.self) {
      div.append(el('div', 'This is an organization.'));
      return div;
    }
    const owners = o.owners || [];
    if (!owners.length) {
      div.append(el('div', o.undetermined ? 'Who it belongs to was not found within the search limits.' : 'Who it belongs to is not recorded.'));
      if (hosting && hosting.missing) div.append(el('div', hosting.missing, 'path'));
      if (hosting && hosting.lookup) div.append(lookupControl(hosting.lookup, a));
      hostsBlock(div, hosting);
      return div;
    }
    owners.forEach((w) => {
      const line = el('div');
      if (w.stand_in) {
        line.append(el('span', 'Registered through '), el('strong', orgLabel(w.org)),
          el('span', ', a privacy service: who it really belongs to is not stated.'));
      } else {
        const ring = el('span', null, 'ring');
        ring.style.borderColor = ownerColor(w.org.id);
        ring.style.display = 'inline-block';
        ring.style.verticalAlign = 'middle';
        const name = el('button', orgLabel(w.org), 'link');
        name.addEventListener('click', () => showAsset(w.org.id).catch(showError));
        line.append(ring, el('span', w.basis === 'provider_range' ? ' Address space held by ' : ' Belongs to '), name);
        if (w.basis === 'provider_range') {
          line.append(el('span', ' (in its published IP ranges)', 'muted'));
        } else if (w.basis === 'covering_block') {
          const wide = ((w.path || [])[0] || {}).to;
          line.append(el('span', ' (registered for ' + (wide || 'a wider block') + ', which holds it)', 'muted'));
        }
      }
      div.append(line);
      const path = (w.path || []).map((p) => p.from + ' —' + p.label + '→ ' + p.to).join('  ·  ');
      if (path) div.append(el('div', 'because ' + path, 'path'));
    });
    hostsBlock(div, hosting);
    return div;
  }

  // hostsBlock lists who hosts or runs an asset, apart from who owns it:
  // the holder of the address space it is on and the network announcing it.
  function hostsBlock(div, hosting) {
    const hosts = (hosting && hosting.hosts) || [];
    if (!hosts.length) return;
    const ROLE = { 'address space': 'Address space of', network: 'Network of', 'cloud provider': 'Cloud provider' };
    const box = el('div', null, 'hosts');
    box.append(el('div', 'Hosted or run by', 'muted'));
    hosts.forEach((h) => {
      const line = el('div');
      const name = el('button', orgLabel(h.org), 'link');
      name.addEventListener('click', () => showAsset(h.org.id).catch(showError));
      line.append(el('span', (ROLE[h.role] || h.role) + ' '), name, el('span', ' · ' + h.via, 'muted'));
      box.append(line);
    });
    div.append(box);
  }

  // registrantGroupBlock shows the organizations an operator's networks are
  // registered to when their registry records share contacts. It is shown
  // only: the records do not say which of them is the parent, so nothing is
  // recorded.
  function registrantGroupBlock(g) {
    const box = el('div', null, 'owner registrants');
    box.append(el('div', 'Its networks are registered to a group of organizations', 'muted'));
    (g.registrants || []).forEach((r) => {
      const line = el('div');
      const name = el('button', orgLabel(r.organization), 'link');
      name.addEventListener('click', () => showAsset(r.organization.id).catch(showError));
      const n = r.networks || 0;
      line.append(name, el('span', ' · ' + n.toLocaleString() + (n === 1 ? ' network' : ' networks'), 'muted'));
      box.append(line);
    });
    // a registry contact's key is its RDAP address: its handle is enough
    const contacts = (g.contacts || []).map((c) => String(c.key || c.id).replace(/^.*\/entity\//, ''));
    if (contacts.length) {
      box.append(el('div', 'Their registry records name the same contacts: ' + contacts.join(', '), 'path'));
    }
    box.append(el('div', 'Shown only: the records do not say which organization is the parent, so no ' +
      'relationship is recorded. ' + (g.read || 0).toLocaleString() + ' of its registered networks were read.', 'path'));
    return box;
  }

  // lookupControl says which registration would name the owner and, for a
  // link the operator's connection drew, asks the engine to read it: a
  // session of its own that does only that lookup.
  function lookupControl(lk, a) {
    const KIND = { domain: 'the registration of the domain', netblock: 'the registration of the address block',
      asn: 'the registration of AS' };
    const wrap = el('div', null, 'lookup');
    wrap.append(el('span', 'Reading ' + (KIND[lk.kind] || lk.kind) + ' ' + lk.value + ' would name it.', 'hint'));
    const access = state.review || {};
    if (!access.can_look_up) {
      if (access.look_up_reason) wrap.title = access.look_up_reason;
      return wrap;
    }
    const b = el('button', 'Look up who holds it');
    b.type = 'button';
    b.title = 'Ask the registry now, through the engine (a few seconds; up to two minutes)';
    const said = el('div', null, 'path');
    b.addEventListener('click', async () => {
      b.disabled = true;
      b.textContent = 'Asking the registry…';
      try {
        const ans = await apiPost('lookup', { id: a.id });
        // what has no owner drawn may have one now: the block and the
        // addresses in it
        const stale = cy.nodes().not('.group').filter((n) => !ownerOf(n.id())).map((n) => n.id());
        stale.forEach((id) => state.ownership.delete(id));
        state.ownership.delete(a.id);
        await fetchOwners(stale.concat([a.id]));
        if (ans.asset && state.selected === a.id) {
          renderDetails(ans.asset);
          if (ans.text) $('details').prepend(el('p', ans.text, 'lookedup'));
        } else {
          said.textContent = ans.text || '';
        }
      } catch (err) {
        b.disabled = false;
        b.textContent = 'Look up who holds it';
        said.textContent = 'The lookup failed: ' + err.message;
      }
    });
    wrap.append(' ', b, said);
    return wrap;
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
    if (state.chart) p.set('chart', state.chart);
    if (state.turn) p.set('turn', 'on');
    if (state.theme !== 'auto') p.set('theme', state.theme);
    if (!state.panel) p.set('panel', 'off');
    if (!state.details) p.set('details', 'off');
    p.set('limit', String(state.limit));
    if (state.hiddenTypes.size) p.set('hide', [...state.hiddenTypes].join(','));
    if (state.hiddenLabels.size) p.set('hideRel', [...state.hiddenLabels].join(','));
    if (!state.ownerColor) p.set('owners', 'off');
    if (state.fill) p.set('fill', state.fill);
    if (state.partyColor) p.set('parties', 'on');
    if (state.overlays.size) p.set('ov', [...state.overlays].join(','));
    if (!state.witness) p.set('witness', 'off');
    if (state.newSince) p.set('new', state.newSince === 'date' ? $('newDate').value : state.newSince);
    if (state.staleSince) p.set('stale', state.staleSince === 'date' ? $('staleDate').value : state.staleSince);
    if (state.scopeDim) p.set('scope', 'dim');
    if (!state.minimap) p.set('map', 'off');
    if (state.overlays.has('attack') && state.attackPath) p.set('ap', String(state.attackPath));
    // the evidence of a finding is drawn again when the page is, or its
    // address shared
    if (state.evidence && state.evidence.root === state.focus) {
      p.set('evidence', state.evidence.paths);
      p.set('finding', state.evidence.title);
      if (state.evidence.of) p.set('of', state.evidence.of);
    }
    history.replaceState(null, '', '#' + p.toString());
    if (shell) shell.graphMoved(location.hash);
    // the view of hosting brings a layout of its own, which the user did not
    // choose
    if (state.fill === 'infrastructure') return;
    try {
      localStorage.setItem(VIEW_KEPT, new URLSearchParams([...p].filter(([k]) => VIEW.includes(k))).toString());
    } catch (err) { /* the browser keeps nothing here */ }
  }

  // VIEW are the View options an address holds. They are kept in this browser
  // for an address that names only an asset.
  const VIEW = ['layout', 'dims', 'turn', 'panel', 'details', 'limit', 'owners', 'map'];
  const VIEW_KEPT = 'amass-explorer-view';

  function loadHash() {
    const p = new URLSearchParams(location.hash.slice(1));
    if (!p.has('layout')) {
      try {
        new URLSearchParams(localStorage.getItem(VIEW_KEPT) || '').forEach((v, k) => { if (!p.has(k)) p.set(k, v); });
      } catch (err) { /* the browser keeps nothing here */ }
    }
    const split = (s) => (s ? s.split(',').filter(Boolean) : []);
    // a 3D layout in an older address is the 3D switch now
    setDims(p.get('dims') === '3' || p.get('layout') === '3d' ? 3 : 2);
    state.layout = ['force', 'hierarchy', 'radial', 'layers', 'owners'].includes(p.get('layout')) ? p.get('layout') : 'force';
    let saved = '';
    try {
      saved = localStorage.getItem('amass-explorer-theme') || '';
    } catch (err) {
      saved = '';
    }
    state.theme = THEME_NAMES.includes(p.get('theme')) ? p.get('theme') :
      (THEME_NAMES.includes(saved) ? saved : 'auto');
    try {
      state.popLabels = localStorage.getItem('amass-explorer-labels') !== 'off';
    } catch (err) {
      state.popLabels = true;
    }
    $('popLabels').checked = state.popLabels;
    state.panel = p.get('panel') !== 'off';
    state.details = p.get('details') !== 'off';
    const limit = parseInt(p.get('limit'), 10);
    if (limit >= 100 && limit <= 5000) state.limit = limit;
    split(p.get('hide')).forEach((t) => state.hiddenTypes.add(t));
    split(p.get('hideRel')).forEach((l) => state.hiddenLabels.add(l));
    state.ownerColor = p.get('owners') !== 'off';
    state.fill = ['footprint', 'infrastructure', 'address'].includes(p.get('fill')) ? p.get('fill') : '';
    state.partyColor = p.get('parties') === 'on';
    $('partyColor').checked = state.partyColor;
    split(p.get('ov'))
      .filter((o) => o === 'proposals' || o === 'attack' || FAMILIES.some(([f]) => f === o))
      .forEach((o) => state.overlays.add(o));
    $('ovProposals').checked = state.overlays.has('proposals');
    // the proposals are read and decided in the review window
    // and each window opens again with what it draws
    $('reviewWin').hidden = !state.overlays.has('proposals');
    $('signalsWin').hidden = !FAMILIES.some(([f]) => state.overlays.has(f));
    $('attackWin').hidden = !state.overlays.has('attack');
    Object.entries(WINDOWS).forEach(([name, w]) => {
      if (!$(w.win).hidden) placeWindow($(w.win));
      markWindow(name);
    });
    $('ovAttack').checked = state.overlays.has('attack');
    state.attackPath = Math.max(0, parseInt(p.get('ap') || '0', 10) || 0);
    const timeChoice = (key, select, date) => {
      const v = p.get(key) || '';
      if (/^\d{4}-\d{2}-\d{2}$/.test(v)) {
        $(date).value = v;
        $(date).hidden = false;
        $(select).value = 'date';
        return 'date';
      }
      if ([...$(select).options].some((o) => o.value === v)) {
        $(select).value = v;
        return v;
      }
      return '';
    };
    state.newSince = timeChoice('new', 'newSince', 'newDate');
    state.staleSince = timeChoice('stale', 'staleSince', 'staleDate');
    state.scopeDim = p.get('scope') === 'dim';
    $('scopeDim').checked = state.scopeDim;
    state.minimap = p.get('map') !== 'off';
    state.turn = p.get('turn') === 'on';
    state.chart = /^[a-z]+$/.test(p.get('chart') || '') ? p.get('chart') : '';
    $('turn').setAttribute('aria-pressed', String(state.turn));
    if (p.get('witness') === 'off') state.witness = false;
    $('sigWitness').checked = state.witness;
    FAMILIES.forEach(([f]) => { $(SIGNAL_BOX[f]).checked = state.overlays.has(f); });
    $('layout').value = state.layout;
    $('limit').value = state.limit;
    $('ownerColor').checked = state.ownerColor;
  }

  // ---- wiring ----

  cy.on('tap', 'node', (ev) => select(ev.target.id()));
  cy.on('tap', 'edge', (ev) => pickEdge(ev.target));
  // Cytoscape takes a click as a relation's only within about 8 pixels of
  // its line, which a thin line at a low zoom makes hard to hit. A click on
  // empty space takes the nearest relation within EDGE_REACH pixels, and
  // the relation a click would take is lit as the pointer moves.
  const EDGE_REACH = 20;
  let hoverEdge = null;
  let hoverFrame = 0;
  let hoverAt = null;
  function setHover(edge) {
    if (hoverEdge === edge) return;
    if (hoverEdge && hoverEdge.inside()) hoverEdge.removeClass('hover');
    hoverEdge = edge;
    if (edge) edge.addClass('hover');
    $('graph').style.cursor = edge ? 'pointer' : '';
  }
  function segDist(px, py, ax, ay, bx, by) {
    const dx = bx - ax;
    const dy = by - ay;
    const len = dx * dx + dy * dy;
    let k = len ? ((px - ax) * dx + (py - ay) * dy) / len : 0;
    k = Math.max(0, Math.min(1, k));
    return Math.hypot(px - (ax + k * dx), py - (ay + k * dy));
  }
  // nearestEdge is the drawn relation nearest a point on the screen, within
  // reach, preferring those a spotlight keeps bright.
  function nearestEdge(pos, reach) {
    let best = null;
    let bestD = reach;
    cy.edges(':visible').forEach((e) => {
      if (e.hasClass('spotdim') || e.hasClass('faded')) return;
      const s = e.renderedSourceEndpoint();
      const t = e.renderedTargetEndpoint();
      if (!s || !t || !isFinite(s.x) || !isFinite(t.x)) return;
      if (Math.min(s.x, t.x) - reach > pos.x || Math.max(s.x, t.x) + reach < pos.x ||
          Math.min(s.y, t.y) - reach > pos.y || Math.max(s.y, t.y) + reach < pos.y) {
        // a curved relation can bow outside its ends' box: check its middle too
        const m = e.renderedMidpoint();
        if (!m || Math.hypot(m.x - pos.x, m.y - pos.y) > reach + Math.hypot(t.x - s.x, t.y - s.y) / 2) return;
      }
      const m = e.renderedMidpoint() || { x: (s.x + t.x) / 2, y: (s.y + t.y) / 2 };
      const d = Math.min(segDist(pos.x, pos.y, s.x, s.y, m.x, m.y), segDist(pos.x, pos.y, m.x, m.y, t.x, t.y));
      if (d < bestD) {
        bestD = d;
        best = e;
      }
    });
    return best;
  }
  // pickEdge selects a relation and shows its details. A click on empty
  // space unselects everything after its tap handlers run, so the selection
  // waits for that.
  function pickEdge(edge) {
    setTimeout(() => {
      if (!edge.inside()) return;
      cy.elements(':selected').unselect();
      edge.select();
    }, 0);
    selectEdge(edge).catch(showError);
  }
  cy.on('mouseover', 'edge', (ev) => setHover(ev.target));
  cy.on('mouseout', 'edge', () => setHover(null));
  cy.on('mousemove', (ev) => {
    if (ev.target !== cy) return;
    hoverAt = ev.renderedPosition;
    if (hoverFrame) return;
    hoverFrame = requestAnimationFrame(() => {
      hoverFrame = 0;
      if (hoverAt) setHover(nearestEdge(hoverAt, EDGE_REACH));
    });
  });
  cy.on('mouseover', 'node', () => setHover(null));
  $('graph').addEventListener('mouseleave', () => { hoverAt = null; setHover(null); });
  cy.on('tap', (ev) => {
    if (ev.target !== cy) return;
    const near = nearestEdge(ev.renderedPosition, EDGE_REACH);
    if (near) pickEdge(near);
    else clearSpot();
  });
  cy.on('remove', 'edge', (ev) => { if (ev.target === hoverEdge) setHover(null); });
  cy.on('add remove', schedule3D);
  // a spotlight takes in what the drawing gains or loses
  let spotTimer = 0;
  cy.on('add remove', () => {
    if (!state.spot) return;
    clearTimeout(spotTimer);
    spotTimer = setTimeout(applySpot, 80);
  });
  let sizeTimer = 0;
  cy.on('add remove', 'edge', () => {
    clearTimeout(sizeTimer);
    sizeTimer = setTimeout(() => { sizeNodes(); updateFast(); }, 60);
  });
  // hovering an asset lights it and what it joins, and fades the rest
  cy.on('mouseover', 'node', (ev) => {
    ev.target.addClass('pointed');
    showTip(ev.target, ev.renderedPosition);
    if (state.spot || cy.nodes().length < 2 || cy.nodes().length > 1500) return;
    cy.elements().addClass('faded');
    ev.target.closedNeighborhood().removeClass('faded').addClass('lit');
  });
  cy.on('mouseout', 'node', (ev) => {
    ev.target.removeClass('pointed');
    $('tip').hidden = true;
    cy.elements().removeClass('faded lit');
  });
  cy.on('pan zoom drag', () => { $('tip').hidden = true; });
  // zoomed out, the relations' widths are worked out again for the new zoom
  // once it settles, so lines keep their width on the screen
  let widthTimer = 0;
  cy.on('zoom', () => {
    clearTimeout(widthTimer);
    widthTimer = setTimeout(() => {
      const z = cy.zoom();
      if (Math.min(1, z) === Math.min(1, edgeZoom)) return;
      edgeZoom = z;
      cy.edges().updateStyle();
    }, 120);
  });
  cy.on('dbltap', 'node', (ev) => {
    const oe = ev.originalEvent;
    if (oe && oe.shiftKey && !state.inside) {
      putAway(ev.target.id());
      return;
    }
    bringIn(ev.target.id()).catch(showError);
  });
  cy.on('add remove', 'node', scheduleTypes);

  // showTip says what an asset is and what clicking it does.
  function showTip(n, at) {
    const tip = $('tip');
    tip.replaceChildren();
    if (n.hasClass('group')) {
      const of = cy.getElementById(n.data('of'));
      tip.append(el('div', n.data('display'), 't'),
        el('div', 'linked to ' + (of.nonempty() ? of.data('label') : '') + ', not drawn yet', 'k'),
        el('div', 'Click: details, to look inside · Double-click: bring in the next ' + Math.min(GROUP_PAGE, n.data('count')), 'a'));
    } else {
      tip.append(el('div', n.data('label'), 't'));
      const w = ownerOf(n.id());
      tip.append(el('div', n.data('type') + (w && w.label ? ' · belongs to ' + w.label : ''), 'k'));
      let left = 0;
      (state.expansions.get(n.id()) || new Map()).forEach((r) => { if (r.next) left = Math.max(left, r.total - r.shown); });
      const groups = cy.nodes('.group').filter((g) => g.data('of') === n.id()).length;
      if (state.inside) {
        tip.append(el('div', n.id() === state.inside.of ? 'The asset the group is linked to' :
          'Click: details · Double-click: ' + (state.inside.chosen.has(n.id()) ? 'leave it in the group' :
            'bring it out when leaving') + (n.hasClass('already') ? ' · already in the drawing' : ''), 'a'));
      } else tip.append(el('div', 'Click: details · Double-click: bring in neighbours' +
        (broughtBy(n.id()).size ? ' · Shift-double-click: put them away' : '') +
        (left ? ' (' + left.toLocaleString() + ' more)' : '') + (groups ? ' · ' + groups + ' groups not drawn' : ''), 'a'));
    }
    const stage = $('stage');
    tip.hidden = false;
    const x = Math.min(at.x + 16, stage.clientWidth - tip.offsetWidth - 8);
    const y = Math.min(at.y + 16, stage.clientHeight - tip.offsetHeight - 8);
    tip.style.left = Math.max(8, x) + 'px';
    tip.style.top = Math.max(8, y) + 'px';
  }

  // ---- moving the view: arrows, zoom, keys ----

  const PAN = { up: [0, 1], down: [0, -1], left: [1, 0], right: [-1, 0] };

  function nav(action) {
    if (action === 'help') {
      $('help').hidden = !$('help').hidden;
      return;
    }
    if (action === 'map') {
      state.minimap = !state.minimap;
      drawMap();
      saveHash();
      return;
    }
    if (action === 'turn') {
      // the 3D drawing turns slowly while no one moves it
      state.turn = !state.turn;
      $('turn').setAttribute('aria-pressed', String(state.turn));
      if (view3d) view3d.turn(state.turn);
      saveHash();
      return;
    }
    if (state.dims === 3) {
      nav3D(action);
      return;
    }
    const box = $('graph');
    const middle = { x: box.clientWidth / 2, y: box.clientHeight / 2 };
    const opts = { duration: 160, easing: 'ease-out-cubic' };
    if (PAN[action]) {
      const step = Math.max(60, Math.min(box.clientWidth, box.clientHeight) * 0.2);
      cy.stop(true, true).animate({ panBy: { x: PAN[action][0] * step, y: PAN[action][1] * step } }, opts);
    } else if (action === 'in' || action === 'out') {
      const level = Math.max(cy.minZoom(), Math.min(cy.maxZoom(), cy.zoom() * (action === 'in' ? 1.3 : 1 / 1.3)));
      cy.stop(true, true).animate({ zoom: { level, renderedPosition: middle } }, opts);
    } else if (action === 'fit') {
      cy.animate({ fit: { eles: cy.elements().not('.hidden'), padding: 40 } }, { duration: 300 });
    } else if (action === 'center') {
      const n = cy.getElementById(state.focus);
      if (n.nonempty()) cy.animate({ center: { eles: n }, zoom: Math.max(cy.zoom(), 0.9) }, { duration: 300 });
    }
  }

  // nav3D moves the 3D camera: the arrows pan it (dragging turns it), and
  // zooming moves it towards what it looks at.
  function nav3D(action) {
    if (!fg) return;
    const c = fg.cameraPosition();
    const controls = fg.controls();
    const t = controls && controls.target ? controls.target : { x: 0, y: 0, z: 0 };
    const look = { x: t.x, y: t.y, z: t.z };
    const away = { x: c.x - look.x, y: c.y - look.y, z: c.z - look.z };
    const dist = Math.max(1, Math.hypot(away.x, away.y, away.z));
    if (action === 'fit') {
      view3d.level();
      fg.zoomToFit(400, 40);
    } else if (action === 'in' || action === 'out') {
      const f = action === 'in' ? 0.75 : 1.33;
      fg.cameraPosition({ x: look.x + away.x * f, y: look.y + away.y * f, z: look.z + away.z * f }, look, 200);
    } else if (action === 'center') {
      const n = fgNodes.get(state.focus);
      if (n && n.x !== undefined) {
        const r = Math.min(dist, 300) / dist;
        fg.cameraPosition({ x: n.x + away.x * r, y: n.y + away.y * r, z: n.z + away.z * r }, { x: n.x, y: n.y, z: n.z }, 600);
      }
    } else if (PAN[action]) {
      // the camera's own right and up, from its world matrix
      const m = fg.camera().matrixWorld.elements;
      const right = { x: m[0], y: m[1], z: m[2] };
      const up = { x: m[4], y: m[5], z: m[6] };
      const step = dist * 0.15;
      // PAN gives the direction the drawing moves; the camera goes the other way
      const dx = -PAN[action][0] * step;
      const dy = PAN[action][1] * step;
      const d = { x: right.x * dx + up.x * dy, y: right.y * dx + up.y * dy, z: right.z * dx + up.z * dy };
      fg.cameraPosition({ x: c.x + d.x, y: c.y + d.y, z: c.z + d.z }, { x: look.x + d.x, y: look.y + d.y, z: look.z + d.z }, 150);
    }
  }

  // holding an arrow keeps the view moving
  let navTimer = 0;
  document.querySelectorAll('#nav button').forEach((b) => {
    const action = b.dataset.pan || b.dataset.nav;
    b.addEventListener('pointerdown', (ev) => {
      ev.preventDefault();
      nav(action);
      if (b.dataset.pan || action === 'in' || action === 'out') {
        clearInterval(navTimer);
        navTimer = setInterval(() => nav(action), 170);
      }
    });
    // a key on the button, not a pointer, also moves the view
    b.addEventListener('click', (ev) => { if (ev.detail === 0) nav(action); });
  });
  ['pointerup', 'pointerleave', 'pointercancel', 'blur'].forEach((t) => window.addEventListener(t, () => clearInterval(navTimer)));
  wireMenus();
  document.addEventListener('keydown', (ev) => {
    if (menuKey(ev)) {
      ev.preventDefault();
      return;
    }
    const tag = (ev.target && ev.target.tagName) || '';
    if (['INPUT', 'SELECT', 'TEXTAREA'].includes(tag) && !(ev.altKey && tag !== 'TEXTAREA')) return;
    if (menuShortcut(ev)) {
      ev.preventDefault();
      return;
    }
    if (ev.metaKey || ev.ctrlKey || ev.altKey) return;
    const keys = { ArrowUp: 'up', ArrowDown: 'down', ArrowLeft: 'left', ArrowRight: 'right', '+': 'in', '=': 'in',
      '-': 'out', '0': 'fit', c: 'center', '?': 'help', m: 'map', t: 'turn' };
    if (ev.key === 'Escape') {
      if (!$('help').hidden) $('help').hidden = true;
      else if (!$('chartPane').hidden) closeChart();
      else if (state.spot) clearSpot();
      else if (state.inside) leaveGroup().catch(showError);
      return;
    }
    if (keys[ev.key]) {
      ev.preventDefault();
      nav(keys[ev.key]);
    }
  });
  $('spotClear').addEventListener('click', clearSpot);
  Object.entries(CHART_NAMES).forEach(([kind, name]) => $('chartKind').append(new Option(name, kind)));
  $('chartKind').addEventListener('change', () => {
    if (!$('chartPane').hidden) drawChart($('chartKind').value).catch(showError);
  });
  $('chartClose').addEventListener('click', closeChart);
  $('helpClose').addEventListener('click', () => {
    $('help').hidden = true;
    try {
      localStorage.setItem('amass-explorer-help', 'seen');
    } catch (err) {
      // the help shows again next time
    }
  });
  $('layout').addEventListener('change', () => { state.layout = $('layout').value; arrange(); saveHash(); });
  $('popLabels').addEventListener('change', () => {
    state.popLabels = $('popLabels').checked;
    try {
      localStorage.setItem('amass-explorer-labels', state.popLabels ? 'on' : 'off');
    } catch (err) {
      // a browser that keeps nothing keeps the choice for this page
    }
    cy.style(styles(THEMES[resolvedTheme()]));
    mark3D();
  });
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
  FAMILIES.forEach(([family]) => {
    $(SIGNAL_BOX[family]).addEventListener('change', () => {
      if ($(SIGNAL_BOX[family]).checked) {
        state.overlays.add(family);
        overlaySignals(state.focus, family).then(arrange).catch(showError);
      } else {
        state.overlays.delete(family);
        clearSignals(family);
      }
      saveHash();
    });
  });
  $('ovAttack').addEventListener('change', () => {
    if ($('ovAttack').checked) {
      state.overlays.add('attack');
      overlayAttack().catch(showError);
    } else {
      state.overlays.delete('attack');
      clearAttack();
    }
    saveHash();
  });
  $('proposalKind').addEventListener('change', () => {
    state.reviewKind = $('proposalKind').value;
    renderProposalList();
  });
  $('tickAll').addEventListener('click', () => {
    const shown = shownProposals();
    const all = shown.every((p) => state.ticked.has(p.id));
    shown.forEach((p) => { if (all) state.ticked.delete(p.id); else state.ticked.add(p.id); });
    renderProposalList();
  });
  const batch = (decision) => {
    const ids = [...state.ticked].filter((id) => proposalByID(id));
    if (ids.length > 100) {
      showError(new Error('At most 100 proposals are decided at once; untick some.'));
      return;
    }
    confirmDecisions(ids.map((id) => {
      const d = { id, decision };
      const p = proposalByID(id);
      // a name ticked from the classifier's answers is approved as it answers
      if (decision === 'approve' && NAME_KIND.test(id) && p && p.advice) d.as = p.advice.kind;
      return d;
    })).catch(showError);
  };
  $('trainNames').addEventListener('click', () => trainNames().catch(showError));
  $('tickAdvice').addEventListener('click', () => {
    shownProposals().forEach((p) => { if (p.advice) state.ticked.add(p.id); });
    renderProposalList();
  });
  $('classifyNames').addEventListener('click', classifyNames);
  $('batchApprove').addEventListener('click', () => batch('approve'));
  $('batchReject').addEventListener('click', () => batch('reject'));
  $('ovProposals').addEventListener('change', () => {
    if ($('ovProposals').checked) {
      state.overlays.add('proposals');
      overlayProposals().then(arrange).catch(showError);
    } else {
      state.overlays.delete('proposals');
      clearProposals();
    }
    saveHash();
  });
  [['newSince', 'newDate'], ['staleSince', 'staleDate']].forEach(([select, date]) => {
    const changed = () => {
      $(date).hidden = $(select).value !== 'date';
      state[select] = $(select).value;
      applyTime();
      scheduleMap();
      saveHash();
    };
    $(select).addEventListener('change', changed);
    $(date).addEventListener('change', changed);
  });
  $('scopeDim').addEventListener('change', () => {
    state.scopeDim = $('scopeDim').checked;
    applyScope();
    scheduleMap();
    saveHash();
  });
  cy.on('render viewport', scheduleMap);
  $('minimap').addEventListener('pointerdown', (ev) => {
    ev.preventDefault();
    mapPan(ev);
    const move = (e2) => mapPan(e2);
    const up = () => { window.removeEventListener('pointermove', move); window.removeEventListener('pointerup', up); };
    window.addEventListener('pointermove', move);
    window.addEventListener('pointerup', up);
  });
  $('sigWitness').addEventListener('change', () => {
    state.witness = $('sigWitness').checked;
    saveHash();
    refreshOverlays().then(arrange).catch(showError);
  });
  $('partyColor').addEventListener('change', () => {
    state.partyColor = $('partyColor').checked;
    applyParties();
    saveHash();
  });
  $('limit').addEventListener('change', () => {
    const v = parseInt($('limit').value, 10);
    if (v >= 100 && v <= 5000) { state.limit = v; makeRoom(); updateShown(); renderOwners(); renderTypes(); saveHash(); }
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
      schedule3D();
      saveHash();
    });
  });

  // goTo opens the graph where an address asks: at an asset, or filled with a
  // view of it. A page that lists proposals opens it at one of them, and a
  // report at what a finding rests on, or at a name it holds.
  async function goTo(asked) {
    const named = !asked.get('focus') && asked.get('name');
    const first = asked.get('focus') || (await (named ? api('named', { name: named }) : api('start'))).id;
    const fill = { footprint, infrastructure, address: addressFill }[asked.get('fill')];
    if (fill) await fill(first);
    else if (asked.get('proposal')) await focusProposal(asked.get('proposal'), first);
    else if (asked.get('evidence')) await showEvidence(first, asked.get('evidence'), asked.get('finding') || 'Evidence', asked.get('of') || '');
    else if (first === state.focus && cy.getElementById(first).nonempty()) {
      // the focus already: the view moves to it, and the drawing stays
      await select(first);
      nav('center');
    } else await focus(first);
  }

  // shell is the web interface this page is the Graph of, when it is in its
  // frame. It keeps the page while another is shown, and comes back to it with
  // show, at another asset when its address names one. What is drawn and the
  // View options stay as they are.
  const shell = window.parent !== window ? window.parent.AmassApp : null;
  window.AmassGraph = {
    away() { if (fg) fg.pauseAnimation(); },
    show(address) {
      if (fg && state.dims === 3) fg.resumeAnimation();
      // what other pages stored or decided meanwhile
      api('summary', {}, true).then((s) => { state.summary = s; renderSummary(); }).catch(() => {});
      refreshReview();
      if (!address || address === location.hash) return;
      clearSpot();
      state.evidence = null;
      goTo(new URLSearchParams(address.slice(1))).then(() => {
        // an asset asked for is shown, whatever the types hidden
        const n = cy.getElementById(state.focus);
        if (!n.hasClass('hidden')) return;
        state.hiddenTypes.delete(n.data('type'));
        renderTypes();
        cy.elements().forEach(applyFilter);
        schedule3D();
        saveHash();
      }).catch(showError);
    },
  };

  async function start() {
    const asked = new URLSearchParams(location.hash.slice(1));
    loadHash();
    applyTheme();
    applyPanels();
    try {
      $('help').hidden = localStorage.getItem('amass-explorer-help') === 'seen';
    } catch (err) {
      $('help').hidden = true;
    }
    try {
      state.summary = await api('summary');
      // whether this link may decide proposals
      api('review', {}, true).then((a) => {
        state.review = a;
        renderProposalList();
      }).catch(() => {});
      state.palette = state.summary.colors || {};
      renderSummary();
      await goTo(asked);
      if (state.chart) drawChart(state.chart).catch(showError);
    } catch (err) {
      showError(err);
    }
  }
  start();
})();
