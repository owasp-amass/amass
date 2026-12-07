// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package viz

import (
	"encoding/json"
	"io"
	"text/template"
)

// ThreeLibrary is the 3D page's graph library, pinned to one release:
// 3d-force-graph (MIT), which bundles three.js and d3-force-3d.
const ThreeLibrary = "https://cdn.jsdelivr.net/npm/3d-force-graph@1.80.0/dist/3d-force-graph.min.js"

// ThreeIntegrity is ThreeLibrary's subresource integrity: the browser runs
// the file only when its SHA-384 digest is this one. A new release needs
// both changed.
const ThreeIntegrity = "sha384-Y7bC2PBKu8ujxtvo5+Z61OeGdSVRzFsYWBK4i5dnL/U6aFDTodk61qOUkTfInaxS"

const threeTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>OWASP Amass {{ .Title }}</title>
    <script src="{{ .Library }}" integrity="{{ .Integrity }}" crossorigin="anonymous"></script>
    <style>
        html, body { height: 100%; }
        body { margin: 0; overflow: hidden; color: #e6e9ef;
               font: 12px/1.4 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
               background: radial-gradient(ellipse at 50% 35%, #1b2433 0%, #0b0f17 55%, #05070b 100%); }
        .panel { position: absolute; z-index: 1; padding: 10px 12px; border-radius: 10px;
                 background: rgba(16, 21, 31, 0.72); border: 1px solid rgba(255, 255, 255, 0.08);
                 box-shadow: 0 8px 24px rgba(0, 0, 0, 0.35); backdrop-filter: blur(6px); }
        #title { top: 12px; left: 50%; transform: translateX(-50%); text-align: center; padding: 8px 16px; }
        #title b { display: block; font-size: 14px; letter-spacing: .02em; }
        #title span { color: #9aa4b5; }
        #legend { top: 12px; left: 12px; max-height: 78vh; overflow-y: auto; min-width: 180px; }
        #controls { top: 12px; right: 12px; display: flex; gap: 6px; }
        #info { bottom: 12px; left: 12px; max-width: 60vw; min-height: 1.4em; color: #cfd6e3; }
        #info:empty { display: none; }
        .row { display: flex; align-items: center; gap: 8px; padding: 3px 6px; margin: 1px -6px;
               border-radius: 6px; cursor: pointer; user-select: none; }
        .row:hover { background: rgba(255, 255, 255, 0.06); }
        .row.off { opacity: .35; }
        .row .count { margin-left: auto; color: #8d97a8; font-variant-numeric: tabular-nums; }
        .swatch { width: 10px; height: 10px; border-radius: 50%; flex: none;
                  box-shadow: 0 0 8px currentColor; }
        .line { width: 16px; height: 3px; border-radius: 2px; flex: none; }
        h4 { margin: 8px 0 4px; font-size: 11px; text-transform: uppercase; letter-spacing: .08em; color: #8d97a8; }
        h4:first-child { margin-top: 0; }
        button { font: inherit; color: #e6e9ef; background: rgba(255, 255, 255, 0.06); cursor: pointer;
                 border: 1px solid rgba(255, 255, 255, 0.12); border-radius: 7px; padding: 5px 10px; }
        button:hover { background: rgba(255, 255, 255, 0.12); }
        button.on { background: #3b6fd8; border-color: #3b6fd8; }
    </style>
</head>
<body>
    <div id="graph"></div>
    <div id="title" class="panel"><b id="name"></b><span id="counts"></span></div>
    <div id="legend" class="panel"></div>
    <div id="controls" class="panel">
        <button id="flow" type="button" title="Show traffic along every link">Flow</button>
        <button id="spin" type="button" title="Orbit the camera">Spin</button>
        <button id="fit" type="button" title="Fit the drawing to the window">Fit</button>
    </div>
    <div id="info" class="panel"></div>
<script nonce="{{ .Nonce }}">
/* global ForceGraph3D */
var data = {{ .Graph }};
var layers = {{ .Layers }};
var title = {{ .TitleJSON }};
var info = document.getElementById('info');
var legend = document.getElementById('legend');
var DIM = '#2a3140';

// Every label is collected data. It is shown with textContent only: the
// library's own tooltips (nodeLabel, linkLabel) insert HTML, so they are
// not used.
function show(text) { info.textContent = text || ''; }

document.getElementById('name').textContent = title;
document.getElementById('counts').textContent =
    data.nodes.length + ' nodes · ' + data.links.length + ' links';

// a layered drawing stacks its layers in depth, the first on top
function layerOf(n) { return n.layer || n.ring || ''; }
if (layers.length > 0) {
    data.nodes.forEach(function (n) {
        var i = layers.indexOf(layerOf(n));
        if (i >= 0) { n.fz = -140 * i; }
    });
}

// neighbors, for the highlight on hover
var byId = {};
data.nodes.forEach(function (n) { byId[n.id] = n; n.neighbors = []; n.links = []; });
data.links.forEach(function (l) {
    var a = byId[l.source], b = byId[l.target];
    if (!a || !b) { return; }
    a.neighbors.push(b); b.neighbors.push(a);
    a.links.push(l); b.links.push(l);
});

// The legend groups the nodes by the party hosting them, else by layer or
// ring, else by asset type; a click on an entry hides or shows its nodes.
var grouped = data.nodes.some(function (n) { return n.group; });
function keyOf(n) {
    if (grouped) { return n.group || layerOf(n) || n.type; }
    return layers.length > 0 ? layerOf(n) : n.type;
}
var hidden = {};
var counts = {}, colors = {}, order = [];
data.nodes.forEach(function (n) {
    var k = keyOf(n);
    if (!(k in counts)) { counts[k] = 0; colors[k] = n.color; order.push(k); }
    counts[k]++;
});
if (grouped) { order.sort(function (a, b) { return counts[b] - counts[a]; }); }

function heading(text) {
    var h = document.createElement('h4');
    h.textContent = text;
    legend.appendChild(h);
}
function entry(color, text, count, line, onClick) {
    var row = document.createElement('div');
    row.className = 'row';
    var mark = document.createElement('span');
    mark.className = line ? 'line' : 'swatch';
    mark.style.background = color;
    mark.style.color = color;
    row.appendChild(mark);
    row.appendChild(document.createTextNode(text));
    if (count !== null) {
        var c = document.createElement('span');
        c.className = 'count';
        c.textContent = String(count);
        row.appendChild(c);
    }
    if (onClick) { row.addEventListener('click', function () { onClick(row); }); }
    legend.appendChild(row);
}

heading(grouped ? 'Hosted by' : (layers.length > 0 ? 'Rings' : 'Asset types'));
order.forEach(function (k) {
    entry(colors[k], k.replace(/_/g, ' '), counts[k], false, function (row) {
        hidden[k] = !hidden[k];
        row.classList.toggle('off', hidden[k]);
        refresh();
    });
});
var kinds = {};
data.links.forEach(function (l) {
    if (l.kind && !kinds[l.kind]) {
        if (Object.keys(kinds).length === 0) { heading('Signals'); }
        kinds[l.kind] = true;
        entry(l.color, l.kind, null, true, null);
    }
});
if (grouped && layers.length > 0) {
    heading('Layers, top to bottom');
    layers.forEach(function (k) {
        if (data.nodes.some(function (n) { return layerOf(n) === k; })) {
            entry('#8d97a8', k.replace(/_/g, ' '), null, true, null);
        }
    });
}

// highlight: the hovered or selected node, its neighbors and its links
var focus = null;
var lit = new Set(), litLinks = new Set();
function setFocus(n) {
    focus = n;
    lit.clear(); litLinks.clear();
    if (n) {
        lit.add(n);
        n.neighbors.forEach(function (m) { lit.add(m); });
        n.links.forEach(function (l) { litLinks.add(l); });
    }
    refresh();
}
function visible(n) { return !hidden[keyOf(n)]; }
function nodeColor(n) {
    if (focus && !lit.has(n)) { return DIM; }
    return n.color;
}
function linkColor(l) {
    if (focus) { return litLinks.has(l) ? (l.color || '#e6e9ef') : 'rgba(80, 90, 110, 0.12)'; }
    return l.color || 'rgba(170, 185, 210, 0.28)';
}

var flowing = false;
var el = document.getElementById('graph');
var graph = new ForceGraph3D(el, { controlType: 'orbit' })
    .backgroundColor('rgba(0, 0, 0, 0)')
    .nodeLabel(null)
    .linkLabel(null)
    .nodeResolution(16)
    .nodeColor(nodeColor)
    .nodeVisibility(visible)
    .linkVisibility(function (l) {
        var a = typeof l.source === 'object' ? l.source : byId[l.source];
        var b = typeof l.target === 'object' ? l.target : byId[l.target];
        return (!a || visible(a)) && (!b || visible(b));
    })
    .nodeVal(function (n) { return 1.5 + Math.sqrt(n.degree || 0) * 1.4; })
    .nodeOpacity(0.95)
    .linkColor(linkColor)
    .linkOpacity(0.6)
    .linkWidth(function (l) { return litLinks.has(l) ? 1.6 : (l.kind ? 1.0 : 0.35); })
    .linkCurvature(layers.length > 0 ? 0 : 0.12)
    .linkDirectionalArrowLength(2.5)
    .linkDirectionalArrowRelPos(1)
    .linkDirectionalArrowColor(linkColor)
    .linkDirectionalParticles(function (l) { return flowing || litLinks.has(l) ? 3 : 0; })
    .linkDirectionalParticleWidth(1.6)
    .linkDirectionalParticleSpeed(0.006)
    .linkDirectionalParticleColor(function (l) { return l.color || '#9fd3ff'; })
    .onNodeHover(function (n) {
        el.style.cursor = n ? 'pointer' : null;
        if (n) { show(n.title + (n.score ? ' (score ' + n.score + ')' : '')); }
        if (!pinned) { setFocus(n || null); }
    })
    .onLinkHover(function (l) { if (l) { show(l.label); } })
    .onNodeClick(function (n) {
        pinned = n;
        setFocus(n);
        // fly to the node, keeping it in the middle of the view
        var d = 120;
        var r = 1 + d / Math.max(1, Math.hypot(n.x || 0, n.y || 0, n.z || 0));
        graph.cameraPosition({ x: (n.x || 0) * r, y: (n.y || 0) * r, z: (n.z || 0) * r }, n, 1000);
        show(n.title + (n.score ? ' (score ' + n.score + ')' : ''));
    })
    .onBackgroundClick(function () { pinned = null; setFocus(null); show(''); })
    .graphData(data);
var pinned = null;

function refresh() {
    graph.nodeColor(graph.nodeColor())
        .linkColor(graph.linkColor())
        .linkWidth(graph.linkWidth())
        .linkDirectionalParticles(graph.linkDirectionalParticles())
        .nodeVisibility(graph.nodeVisibility())
        .linkVisibility(graph.linkVisibility());
}

var fitted = false;
graph.onEngineStop(function () {
    if (!fitted) { fitted = true; graph.zoomToFit(800, 60); }
});

function toggle(button, on) { button.classList.toggle('on', on); }
var flowButton = document.getElementById('flow');
flowButton.addEventListener('click', function () {
    flowing = !flowing;
    toggle(flowButton, flowing);
    refresh();
});

var spinning = false, angle = 0, spinTimer = null;
var spinButton = document.getElementById('spin');
spinButton.addEventListener('click', function () {
    spinning = !spinning;
    toggle(spinButton, spinning);
    if (!spinning) { clearInterval(spinTimer); return; }
    var p = graph.cameraPosition();
    var dist = Math.hypot(p.x, p.z) || 600;
    angle = Math.atan2(p.x, p.z);
    spinTimer = setInterval(function () {
        angle += Math.PI / 600;
        graph.cameraPosition({ x: dist * Math.sin(angle), z: dist * Math.cos(angle) }, graph.controls().target);
    }, 16);
});
document.getElementById('fit').addEventListener('click', function () { graph.zoomToFit(800, 60); });

window.addEventListener('resize', function () {
    graph.width(window.innerWidth).height(window.innerHeight);
});
</script>
</body>
</html>
`

// ThreePolicy returns the Content-Security-Policy to serve a page WriteThree
// wrote with nonce under: the page runs its own script and the graph
// library from its CDN, and draws on a WebGL canvas; nothing else, whatever
// a label holds.
func ThreePolicy(nonce string) string {
	return "default-src 'none'; script-src 'nonce-" + nonce + "' https://cdn.jsdelivr.net; " +
		"style-src 'unsafe-inline'; img-src data: blob:; base-uri 'none'; form-action 'none'"
}

// WriteThree writes an interactive 3D page of the drawing. layers, when
// given, stack the nodes in depth by their layer (or ring), the first on
// top: the correlation view's Rings, the infrastructure view's
// InfrastructureLayers. nonce marks the page's own script for ThreePolicy;
// it is random for each page, of letters and digits.
func WriteThree(output io.Writer, nonce, title string, nodes []Node, edges []Edge, layers []string) error {
	// The graph is written as one JSON document, which encoding/json makes
	// safe inside a script element: it escapes <, > and &, so no label can
	// end the script or the string it is in.
	data, err := json.Marshal(Data(nodes, edges))
	if err != nil {
		return err
	}
	if layers == nil {
		layers = []string{}
	}
	ldata, err := json.Marshal(layers)
	if err != nil {
		return err
	}
	tdata, err := json.Marshal(safe(title))
	if err != nil {
		return err
	}
	return threePage.Execute(output, struct {
		Nonce, Title, Library, Integrity, Graph, Layers, TitleJSON string
	}{nonce, safe(title), ThreeLibrary, ThreeIntegrity, string(data), string(ldata), string(tdata)})
}

var threePage = template.Must(template.New("three").Parse(threeTemplate))
