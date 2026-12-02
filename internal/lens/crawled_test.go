// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// A crawled page with a password form is a login page in the exposure lens,
// with the software its answer names, counted once whatever its query.
func TestFindExposureCrawledLogins(t *testing.T) {
	g := graphtest.ServicesFixture()
	if g.EvidenceByID == nil {
		g.EvidenceByID = map[string][]graph.Evidence{}
	}
	for _, p := range []struct{ id, raw, path string }{
		{"url-portal", "https://owasp.org/portal", "/portal"},
		{"url-portal-next", "https://owasp.org/portal?next=/a", "/portal"},
	} {
		g.Assets[p.id] = graph.Asset{ID: p.id, Type: "URL", Key: p.raw,
			Content: map[string]any{"url": p.raw, "host": "owasp.org", "path": p.path}}
		g.Links = append(g.Links, graph.Relation{ID: p.id + "-domain", FromID: p.id, ToID: "owasp.org",
			Label: "domain", Type: "SimpleRelation"})
		g.EvidenceByID[p.id] = []graph.Evidence{
			{Kind: httpResponseKind, Property: map[string]any{"status": 200,
				"headers": map[string]any{"X-Powered-By": []any{"PHP/8.2.12"}}}},
			graphtest.SimpleProp("login_form", p.raw),
		}
	}

	r, err := FindExposure(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(r.Classes, func(c ExposureClass) bool { return c.Name == exposureLoginPages })
	if i < 0 {
		t.Fatalf("classes = %+v", r.Classes)
	}
	var crawled []string
	for _, ex := range r.Classes[i].Examples {
		if strings.Contains(ex, "password form") {
			crawled = append(crawled, ex)
		}
	}
	if !slices.Equal(crawled, []string{"https://owasp.org/portal (password form; PHP 8.2.12)"}) {
		t.Errorf("login examples = %v", r.Classes[i].Examples)
	}
}

// A generator names its product in the words before its version, or before
// a dash or a parenthesis; a sentence is not a product name.
func TestGeneratorProduct(t *testing.T) {
	for _, tc := range []struct{ generator, product, version string }{
		{"Example CMS 4.2 (https://cms.example)", "Example CMS", "4.2"},
		{"Acme Pages v3.1.0", "Acme Pages", "3.1.0"},
		{"Sample Builder - makes sites quickly", "Sample Builder", ""},
		{"Example Engine (hosted)", "Example Engine", ""},
		{"Acme Press 7, with plugins", "Acme Press", "7"},
		{"This site was put together by hand over a great many long evenings", "", ""},
		{"", "", ""},
	} {
		p, ok := generatorProduct(tc.generator)
		if ok != (tc.product != "") || p.Product != tc.product || p.Version != tc.version {
			t.Errorf("generatorProduct(%q) = %q %q %v, want %q %q", tc.generator, p.Product, p.Version, ok,
				tc.product, tc.version)
		}
		if ok && (p.Evidence != tc.generator || p.Source == "") {
			t.Errorf("generatorProduct(%q) evidence %q, source %q", tc.generator, p.Evidence, p.Source)
		}
	}
}
