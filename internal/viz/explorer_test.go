// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package viz

import (
	"encoding/json"
	"strings"
	"testing"
)

// The page loads its files from its own link, and only the files it loads
// are served.
func TestExplorerPage(t *testing.T) {
	var b strings.Builder
	if err := WriteExplorer(&b, "/viz/abc"); err != nil {
		t.Fatal(err)
	}
	page := b.String()
	for _, want := range []string{`src="/viz/abc/static/cytoscape.min.js"`, `src="/viz/abc/static/explorer.js"`,
		`href="/viz/abc/static/explorer.css"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	if strings.Contains(page, "https://") {
		t.Error("the page loads something from elsewhere")
	}

	for _, name := range []string{"explorer.js", "explorer3d.js", "explorercharts.js", "explorerdiffs.js", "explorer.css", "amass_icon.svg",
		"amass_icon.svg", "cytoscape.min.js", "3d-force-graph.min.js", "echarts.min.js", "LICENSES.txt"} {
		if data, ctype, ok := ExplorerFile(name); !ok || len(data) == 0 || ctype == "" {
			t.Errorf("%s is not served", name)
		}
	}
	for _, name := range []string{"", "explorer.html", "../viz.go", "explorer/explorer.js", "missing.js", "package.json",
		"three-entry.js"} {
		if _, _, ok := ExplorerFile(name); ok {
			t.Errorf("%q is served", name)
		}
	}
	if p := ExplorerPolicy(); !strings.Contains(p, "script-src 'self'") || strings.Contains(p, "unsafe-eval") {
		t.Errorf("policy = %s", p)
	}
}

// The bundled libraries are the releases package.json pins: a version
// changed there (by a proposed dependency update) fails here until
// go generate ./internal/viz/... has copied the release in, and their
// licences are bundled with them.
func TestExplorerLibrariesMatchPackageJSON(t *testing.T) {
	data, err := explorerFiles.ReadFile("explorer/package.json")
	if err != nil {
		t.Fatal(err)
	}
	var pkg struct {
		Dependencies map[string]string `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		t.Fatal(err)
	}
	files := map[string]struct{ file, marker string }{
		"cytoscape":      {"cytoscape.min.js", `"%s"`},
		"3d-force-graph": {"3d-force-graph.min.js", "// Version %s "},
		"three":          {"3d-force-graph.min.js", "built with three %s "},
		"echarts":        {"echarts.min.js", `version="%s"`},
	}
	if len(pkg.Dependencies) != len(files) {
		t.Errorf("package.json pins %v; the test knows %d libraries", pkg.Dependencies, len(files))
	}
	licences, _ := explorerFiles.ReadFile("explorer/LICENSES.txt")
	for name, version := range pkg.Dependencies {
		f, ok := files[name]
		if !ok {
			t.Errorf("%s is pinned, and the test does not know its file", name)
			continue
		}
		lib, err := explorerFiles.ReadFile("explorer/" + f.file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(lib), strings.Replace(f.marker, "%s", version, 1)) {
			t.Errorf("%s is not release %s: run go generate ./internal/viz/...", f.file, version)
		}
		if !strings.Contains(string(licences), "== "+name+"@"+version+" ") {
			t.Errorf("LICENSES.txt lacks %s@%s: run go generate ./internal/viz/...", name, version)
		}
	}
}

// The page writes collected text as text: never as markup, and the 3D
// tooltips, which the library may show as markup, only escaped: the 3D
// look takes them from explorer.js, which escapes them.
func TestExplorerWritesTextAsText(t *testing.T) {
	files := map[string]string{}
	for _, name := range []string{"explorer.js", "explorer3d.js", "explorercharts.js", "explorerdiffs.js"} {
		data, _, ok := ExplorerFile(name)
		if !ok {
			t.Fatalf("%s is not served", name)
		}
		files[name] = string(data)
		for _, unsafe := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("} {
			if strings.Contains(files[name], unsafe) {
				t.Errorf("%s uses %s", name, unsafe)
			}
		}
	}
	for call, given := range map[string]string{".nodeLabel(": "opts.tooltip(", ".linkLabel(": "opts.linkTooltip("} {
		js := files["explorer3d.js"]
		i := strings.Index(js, call)
		if i < 0 || !strings.Contains(js[i:min(len(js), i+60)], given) || strings.Count(js, call) != 1 {
			t.Errorf("explorer3d.js: %s is not given only the text explorer.js escapes", call)
		}
	}
	for _, option := range []string{"tooltip: (n) =>", "linkTooltip: (l) =>"} {
		js := files["explorer.js"]
		i := strings.Index(js, option)
		if i < 0 || !strings.Contains(js[i:min(len(js), i+60)], "escapeHTML(") {
			t.Errorf("explorer.js: %s is not escaped text", option)
		}
	}
}
