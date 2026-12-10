// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package viz

import (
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

	for _, name := range []string{"explorer.js", "explorer.css", "cytoscape.min.js", "LICENSE-cytoscape.txt"} {
		if data, ctype, ok := ExplorerFile(name); !ok || len(data) == 0 || ctype == "" {
			t.Errorf("%s is not served", name)
		}
	}
	for _, name := range []string{"", "explorer.html", "../viz.go", "explorer/explorer.js", "missing.js"} {
		if _, _, ok := ExplorerFile(name); ok {
			t.Errorf("%q is served", name)
		}
	}
	if p := ExplorerPolicy(); !strings.Contains(p, "script-src 'self'") || strings.Contains(p, "unsafe-eval") {
		t.Errorf("policy = %s", p)
	}
}
