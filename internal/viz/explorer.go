// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package viz

import (
	"embed"
	"html/template"
	"io"
	"path"
	"strings"
)

// The explorer page and what it loads are part of Amass: the page reaches
// only the server that serves it, and works without the internet. Its graph
// libraries are Cytoscape.js and, for 3D, 3d-force-graph with three.js, at
// the releases explorer/package.json pins (explorer/LICENSES.txt holds their
// licences and those of what they bundle); the update program
// (explorer/update, a Go module of its own) copies those releases in,
// building the 3D library from explorer/three-entry.js.
// explorer3d.js gives the 3D view its look; explorercharts.js draws the
// charts with Apache ECharts, at the release package.json pins too;
// explorerforce.js arranges a large drawing, and explorerdiffs.js reads, in the page, a file of differences that amass
// reconcile -o wrote.
//
//go:generate go -C explorer/update run .
//go:embed explorer/explorer.html explorer/explorer.js explorer/explorer3d.js explorer/explorercharts.js
//go:embed explorer/explorerdiffs.js explorer/explorerforce.js
//go:embed explorer/app.html explorer/app.js explorer/appdashboard.js explorer/appreview.js explorer/appchanges.js explorer/appruns.js
//go:embed explorer/apptable.js explorer/appreports.js explorer/appexports.js explorer/appcontrols.js explorer/appconfig.js explorer/appwhy.js explorer/appfit.js explorer/appcharts.js explorer/appgraph.js explorer/app.css
//go:embed explorer/explorer.css explorer/amass_icon.svg explorer/cytoscape.min.js explorer/echarts.min.js
//go:embed explorer/3d-force-graph.min.js explorer/LICENSES.txt explorer/package.json
var explorerFiles embed.FS

var (
	explorerPage = template.Must(template.ParseFS(explorerFiles, "explorer/explorer.html"))
	appPage      = template.Must(template.ParseFS(explorerFiles, "explorer/app.html"))
)

// explorerTypes are the content types of the files the explorer loads.
var explorerTypes = map[string]string{
	".js":  "text/javascript; charset=utf-8",
	".css": "text/css; charset=utf-8",
	".txt": "text/plain; charset=utf-8",
	".svg": "image/svg+xml",
}

// WriteExplorer writes the explorer of the link at base (its path, such as
// /viz/<link>), which loads its script and styles from base/static/ and asks
// base/api/ for the graph. The web interface holds it in a frame.
func WriteExplorer(w io.Writer, base string) error {
	return explorerPage.Execute(w, struct{ Base string }{Base: base})
}

// WriteApp writes the web interface of the link at base: the Dashboard, the
// enumerations and the other pages beside the explorer, which is its Graph
// page (appgraph.js). app.js holds what the pages share, and a file of its own
// each page.
func WriteApp(w io.Writer, base string) error {
	return appPage.Execute(w, struct{ Base string }{Base: base})
}

// ExplorerFile returns a file the explorer page loads, by name
// (explorer.js), and its content type.
func ExplorerFile(name string) ([]byte, string, bool) {
	if name == "" || path.Ext(name) == ".html" || strings.ContainsAny(name, `/\`) {
		return nil, "", false
	}
	ctype, ok := explorerTypes[path.Ext(name)]
	if !ok {
		return nil, "", false
	}
	data, err := explorerFiles.ReadFile("explorer/" + name)
	if err != nil {
		return nil, "", false
	}
	return data, ctype, true
}

// PagePolicy is the Content-Security-Policy of the web interface and the
// explorer: their own script and styles, and requests to their own server
// only. The explorer's library sets styles on the elements it draws, which the
// styles allow. Only a page of the same server may hold either in a frame.
func PagePolicy() string {
	return "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; " +
		"img-src 'self' data: blob:; base-uri 'none'; form-action 'none'; frame-src 'self'; frame-ancestors 'self'"
}
