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
        .row.sel { background: rgba(59, 111, 216, 0.35); }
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
        <button id="fit" type="button" title="Fit the drawing to the window (arrow keys pan, Shift for bigger steps)">Fit</button>
    </div>
    <div id="info" class="panel"></div>
<script nonce="{{ .Nonce }}">
/* global ForceGraph3D */
var data = {{ .Graph }};
var layers = {{ .Layers }};
var typeColors = {{ .TypeColors }};
var ringColors = {{ .RingColors }};
var dims = {{ .Dims }};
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
if (layers.length > 0 && dims === 3) {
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

// Every node is colored by its asset type, each type its own color. The
// legend lists the types (a click hides or shows their nodes), then the
// parties hosting the names, the rings or the layers, and the signals; a
// click on one of those lights its assets and the relations they take part
// in, and dims the rest, until it is clicked again.
var grouped = data.nodes.some(function (n) { return n.group; });
function groupOf(n) {
    if (grouped) { return n.group || ''; }
    return layers.length > 0 ? layerOf(n) : '';
}
function typeColor(t) { return typeColors[t] || '#9e9e9e'; }
// distinct colors for a page's own entries (parties, signals), one per
// entry: hues a golden angle apart
function distinct(i) { return 'hsl(' + Math.round((i * 137.508) % 360) + ', 70%, 60%)'; }

var hidden = {};
var typeCounts = {}, typeOrder = [];
var groupCounts = {}, groupColors = {}, groupOrder = [];
data.nodes.forEach(function (n) {
    n.color = typeColor(n.type);
    if (!(n.type in typeCounts)) { typeCounts[n.type] = 0; typeOrder.push(n.type); }
    typeCounts[n.type]++;
    var g = groupOf(n);
    if (g === '') { return; }
    if (!(g in groupCounts)) { groupCounts[g] = 0; groupOrder.push(g); }
    groupCounts[g]++;
});
typeOrder.sort(function (a, b) { return typeCounts[b] - typeCounts[a] || (a < b ? -1 : 1); });
if (grouped) {
    groupOrder.sort(function (a, b) { return groupCounts[b] - groupCounts[a] || (a < b ? -1 : 1); });
} else if (layers.length > 0) {
    groupOrder.sort(function (a, b) { return layers.indexOf(a) - layers.indexOf(b); });
}
groupOrder.forEach(function (g, i) { groupColors[g] = (!grouped && ringColors[g]) || distinct(i); });

var kindOrder = [];
data.links.forEach(function (l) {
    if (l.kind && kindOrder.indexOf(l.kind) < 0) { kindOrder.push(l.kind); }
});
var kindColors = {};
kindOrder.forEach(function (k, i) { kindColors[k] = distinct(i + groupOrder.length); });
data.links.forEach(function (l) { if (l.kind) { l.color = kindColors[l.kind]; } });

function heading(text) {
    var h = document.createElement('h4');
    h.textContent = text;
    legend.appendChild(h);
}
var rows = [];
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
    rows.push(row);
    return row;
}

heading('Asset types');
typeOrder.forEach(function (t) {
    entry(typeColor(t), t, typeCounts[t], false, function (row) {
        hidden[t] = !hidden[t];
        row.classList.toggle('off', hidden[t]);
        refresh();
    });
});

// the selected party, ring, layer or signal
var selected = null, selectedRow = null;
function select(sel, row) {
    var same = selected && sel && selected.what === sel.what && selected.key === sel.key;
    if (selectedRow) { selectedRow.classList.remove('sel'); }
    selected = same ? null : sel;
    selectedRow = same ? null : row;
    if (selectedRow) { selectedRow.classList.add('sel'); }
    pinned = null;
    focus = null;
    light();
}
if (groupOrder.length > 0) {
    heading(grouped ? 'Hosted by' : 'Rings');
    groupOrder.forEach(function (g) {
        entry(groupColors[g], g.replace(/_/g, ' '), groupCounts[g], false, function (row) {
            select({ what: 'group', key: g }, row);
        });
    });
}
if (kindOrder.length > 0) {
    heading('Signals');
    kindOrder.forEach(function (k) {
        entry(kindColors[k], k, null, true, function (row) { select({ what: 'kind', key: k }, row); });
    });
}
if (grouped && layers.length > 0) {
    heading('Layers, top to bottom');
    layers.forEach(function (k) {
        if (data.nodes.some(function (n) { return layerOf(n) === k; })) {
            entry('#8d97a8', k.replace(/_/g, ' '), null, true, function (row) {
                select({ what: 'layer', key: k }, row);
            });
        }
    });
}

// highlight: the hovered or clicked node, its neighbors and its links; or
// what the selected legend entry stands for, the nodes and the relations
// they take part in, with the nodes at the other end of those
var focus = null, pinned = null;
var lit = new Set(), litLinks = new Set();
function endsOf(l) {
    var a = typeof l.source === 'object' ? l.source : byId[l.source];
    var b = typeof l.target === 'object' ? l.target : byId[l.target];
    return [a, b];
}
function light() {
    lit.clear(); litLinks.clear();
    if (focus) {
        lit.add(focus);
        focus.neighbors.forEach(function (m) { lit.add(m); });
        focus.links.forEach(function (l) { litLinks.add(l); });
    } else if (selected) {
        data.nodes.forEach(function (n) {
            var match = (selected.what === 'group' && groupOf(n) === selected.key) ||
                (selected.what === 'layer' && layerOf(n) === selected.key);
            if (!match) { return; }
            lit.add(n);
            n.links.forEach(function (l) { litLinks.add(l); });
        });
        data.links.forEach(function (l) {
            if (selected.what === 'kind' && l.kind === selected.key) { litLinks.add(l); }
        });
        litLinks.forEach(function (l) {
            endsOf(l).forEach(function (m) { if (m) { lit.add(m); } });
        });
    }
    refresh();
}
function setFocus(n) {
    focus = n;
    light();
}
function dimming() { return focus !== null || selected !== null; }
function visible(n) { return !hidden[n.type]; }
function nodeColor(n) {
    if (dimming() && !lit.has(n)) { return DIM; }
    return n.color;
}
function linkColor(l) {
    if (dimming()) { return litLinks.has(l) ? (l.color || '#e6e9ef') : 'rgba(80, 90, 110, 0.12)'; }
    return l.color || 'rgba(170, 185, 210, 0.28)';
}

var flowing = false;
var el = document.getElementById('graph');
var graph = new ForceGraph3D(el, { controlType: dims === 2 ? 'trackball' : 'orbit' })
    .numDimensions(dims)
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
    .onBackgroundClick(function () {
        pinned = null;
        if (selectedRow) { selectedRow.classList.remove('sel'); }
        selected = null; selectedRow = null;
        setFocus(null);
        show('');
    })
    .graphData(data);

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

// The arrow keys pan the view: the camera and the point it looks at move
// together, across the screen, by a twentieth of their distance a press
// (a fifth with Shift held).
function sub(a, b) { return { x: a.x - b.x, y: a.y - b.y, z: a.z - b.z }; }
function cross(a, b) {
    return { x: a.y * b.z - a.z * b.y, y: a.z * b.x - a.x * b.z, z: a.x * b.y - a.y * b.x };
}
function unit(a) {
    var l = Math.hypot(a.x, a.y, a.z) || 1;
    return { x: a.x / l, y: a.y / l, z: a.z / l };
}
var panKeys = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, 1], ArrowDown: [0, -1] };
window.addEventListener('keydown', function (ev) {
    var dir = panKeys[ev.key];
    if (!dir || ev.altKey || ev.ctrlKey || ev.metaKey) { return; }
    ev.preventDefault();
    var camera = graph.camera(), controls = graph.controls();
    var target = controls.target;
    var dist = Math.hypot(camera.position.x - target.x, camera.position.y - target.y,
        camera.position.z - target.z) || 100;
    var step = dist * (ev.shiftKey ? 0.2 : 0.05);
    var forward = unit(sub(target, camera.position));
    var right = unit(cross(forward, camera.up));
    var up = unit(cross(right, forward));
    var dx = (right.x * dir[0] + up.x * dir[1]) * step;
    var dy = (right.y * dir[0] + up.y * dir[1]) * step;
    var dz = (right.z * dir[0] + up.z * dir[1]) * step;
    camera.position.set(camera.position.x + dx, camera.position.y + dy, camera.position.z + dz);
    target.set(target.x + dx, target.y + dy, target.z + dz);
    if (controls.update) { controls.update(); }
});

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
	return WritePage(output, nonce, title, nodes, edges, layers, 3)
}

// WritePage writes the interactive page of the drawing in dims dimensions,
// 2 or 3 (anything else is 3), as WriteThree describes; in 2 the layers
// are not stacked, since there is no depth to stack them in.
func WritePage(output io.Writer, nonce, title string, nodes []Node, edges []Edge, layers []string, dims int) error {
	if dims != 2 {
		dims = 3
	}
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
	tcolors, err := json.Marshal(typeColors)
	if err != nil {
		return err
	}
	rcolors, err := json.Marshal(ringColors)
	if err != nil {
		return err
	}
	return threePage.Execute(output, struct {
		Nonce, Title, Library, Integrity, Graph, Layers, TitleJSON, TypeColors, RingColors string
		Dims                                                                               int
	}{nonce, safe(title), ThreeLibrary, ThreeIntegrity, string(data), string(ldata), string(tdata), string(tcolors),
		string(rcolors), dims})
}

var threePage = template.Must(template.New("three").Parse(threeTemplate))
