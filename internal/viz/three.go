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

const threeTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>OWASP Amass {{ .Title }}</title>
    <script src="{{ .Library }}"></script>
    <style>
        body { margin: 0; background: #0b0e14; color: #e6e6e6; font-family: sans-serif; overflow: hidden; }
        .panel { position: absolute; padding: 8px 10px; background: rgba(20, 24, 32, 0.85);
                 border: 1px solid #333; border-radius: 4px; font-size: 12px; z-index: 1; }
        #legend { top: 10px; left: 10px; max-height: 80vh; overflow-y: auto; }
        #info { bottom: 10px; left: 10px; max-width: 60vw; min-height: 1em; }
        .swatch { display: inline-block; width: 10px; height: 10px; margin-right: 6px; border-radius: 50%; }
        .line { display: inline-block; width: 14px; height: 3px; margin-right: 6px; vertical-align: middle; }
        h4 { margin: 6px 0 4px; font-size: 12px; }
    </style>
</head>
<body>
    <div id="graph"></div>
    <div id="legend" class="panel"></div>
    <div id="info" class="panel"></div>
<script nonce="{{ .Nonce }}">
/* global ForceGraph3D */
var data = {{ .Graph }};
var layers = {{ .Layers }};
var info = document.getElementById('info');
var legend = document.getElementById('legend');

// Every label is collected data. It is shown with textContent only: the
// library's own tooltips (nodeLabel, linkLabel) insert HTML, so they are
// not used.
function show(text) { info.textContent = text || ''; }

function entry(parent, color, text, line) {
    var row = document.createElement('div');
    var mark = document.createElement('span');
    mark.className = line ? 'line' : 'swatch';
    mark.style.background = color;
    row.appendChild(mark);
    row.appendChild(document.createTextNode(text));
    parent.appendChild(row);
}

function heading(text) {
    var h = document.createElement('h4');
    h.textContent = text;
    legend.appendChild(h);
}

// a layered drawing stacks its rings in depth, the organization on top
if (layers.length > 0) {
    data.nodes.forEach(function (n) {
        var i = layers.indexOf(n.ring);
        if (i >= 0) { n.fz = -150 * i; }
    });
}

var seen = {};
heading(layers.length > 0 ? 'Rings' : 'Asset types');
data.nodes.forEach(function (n) {
    var key = layers.length > 0 ? n.ring : n.type;
    if (!seen[key]) { seen[key] = true; entry(legend, n.color, key.replace(/_/g, ' '), false); }
});
var kinds = {};
data.links.forEach(function (l) {
    if (l.kind && !kinds[l.kind]) {
        if (Object.keys(kinds).length === 0) { heading('Signals'); }
        kinds[l.kind] = true;
        entry(legend, l.color, l.kind, true);
    }
});

var el = document.getElementById('graph');
var graph = new ForceGraph3D(el)
    .backgroundColor('#0b0e14')
    .nodeLabel(null)
    .linkLabel(null)
    .nodeColor('color')
    .nodeVal(function (n) { return 1 + Math.sqrt(n.degree || 0); })
    .nodeOpacity(0.9)
    .linkColor(function (l) { return l.color || 'rgba(200, 200, 200, 0.35)'; })
    .linkWidth(function (l) { return l.kind ? 1.2 : 0.3; })
    .linkDirectionalArrowLength(3)
    .linkDirectionalArrowRelPos(1)
    .onNodeHover(function (n) {
        el.style.cursor = n ? 'pointer' : null;
        if (n) { show(n.title + (n.score ? ' (score ' + n.score + ')' : '')); }
    })
    .onLinkHover(function (l) { if (l) { show(l.label); } })
    .onNodeClick(function (n) {
        // fly to the node, keeping it in the middle of the view
        var d = 90;
        var r = 1 + d / Math.max(1, Math.hypot(n.x || 0, n.y || 0, n.z || 0));
        graph.cameraPosition({ x: (n.x || 0) * r, y: (n.y || 0) * r, z: (n.z || 0) * r }, n, 1000);
        show(n.title + (n.score ? ' (score ' + n.score + ')' : ''));
    })
    .graphData(data);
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

// WriteThree writes an interactive 3D page of the drawing. With layered,
// the rings of the correlation view are stacked in depth, the organization
// on top. nonce marks the page's own script for ThreePolicy; it is random
// for each page, of letters and digits.
func WriteThree(output io.Writer, nonce, title string, nodes []Node, edges []Edge, layered bool) error {
	// The graph is written as one JSON document, which encoding/json makes
	// safe inside a script element: it escapes <, > and &, so no label can
	// end the script or the string it is in.
	data, err := json.Marshal(Data(nodes, edges))
	if err != nil {
		return err
	}
	layers := []string{}
	if layered {
		layers = Rings
	}
	ldata, err := json.Marshal(layers)
	if err != nil {
		return err
	}
	return threePage.Execute(output, struct {
		Nonce, Title, Library, Graph, Layers string
	}{nonce, safe(title), ThreeLibrary, string(data), string(ldata)})
}

var threePage = template.Must(template.New("three").Parse(threeTemplate))
