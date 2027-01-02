// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v6/internal/semantics"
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
			{Kind: httpResponseKind, Property: map[string]any{"status_code": 200,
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

// The libraries a browser found a crawled page running are software of the
// host: those the catalog knows, with the version each reported, and the
// ones whose makers no longer support them said so. A library the catalog
// does not know, a value that is no key and version, and a page with no
// stored answer add nothing.
func TestFindServicesCrawledLibraries(t *testing.T) {
	g := graphtest.VendorFixture()
	if g.EvidenceByID == nil {
		g.EvidenceByID = map[string][]graph.Evidence{}
	}
	page := func(id, path string, evidence ...graph.Evidence) {
		raw := "https://owasp.org" + path
		g.Assets[id] = graph.Asset{ID: id, Type: "URL", Key: raw,
			Content: map[string]any{"url": raw, "host": "owasp.org", "path": path}}
		g.Links = append(g.Links, graph.Relation{ID: id + "-domain", FromID: id, ToID: "owasp.org",
			Label: "domain", Type: "SimpleRelation"})
		g.EvidenceByID[id] = evidence
	}
	answer := graph.Evidence{Kind: httpResponseKind, Property: map[string]any{"status_code": 200,
		"headers": map[string]any{"Server": []any{"nginx"}}}}
	page("url-lib-a", "/", answer, graphtest.SimpleProp("library", "jquery 3.4.1"),
		graphtest.SimpleProp("library", "angularjs 1.8.3"), graphtest.SimpleProp("library", "acmewidgets 1.9.4"),
		graphtest.SimpleProp("library", "jquery latest"))
	page("url-lib-b", "/about", answer, graphtest.SimpleProp("library", "jquery 3.4.1"),
		graphtest.SimpleProp("library", "bootstrap 4.6.2"), graphtest.SimpleProp("library", "ckeditor 4.22.1"))
	page("url-lib-c", "/unanswered", graphtest.SimpleProp("library", "bootstrap 3.3.7"))

	r, err := FindServices(context.Background(), g,
		graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}, g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Crawled) != 1 || r.Crawled[0].Answers != 2 {
		t.Fatalf("crawled = %+v", r.Crawled)
	}
	var labels []string
	for _, p := range r.Crawled[0].Identified {
		labels = append(labels, p.Label())
		if p.Product == "jQuery" && (p.Evidence != "jquery 3.4.1" || p.Vendor != "OpenJS Foundation" ||
			!strings.HasPrefix(p.Source, "https://")) {
			t.Errorf("jQuery = %+v", p)
		}
	}
	slices.Sort(labels)
	if want := []string{"AngularJS 1.8.3", "Bootstrap 4.6.2", "CKEditor 4.22.1", "jQuery 3.4.1", "nginx"}; !slices.Equal(
		labels, want) {
		t.Errorf("identified = %v, want %v", labels, want)
	}
	if u := r.Crawled[0].Unsupported; len(u) != 2 || u[0].Product != "AngularJS" || u[0].Version != "1.8.3" ||
		u[0].Series != "1" || u[1].Product != "Bootstrap" || u[1].Version != "4.6.2" {
		t.Errorf("unsupported = %+v", u)
	}
}

// A library fingerprint reads a key and a version, so it captures the
// version, and it matches nothing else.
func TestLibraryFingerprints(t *testing.T) {
	for name, f := range map[string]productFingerprint{
		"without a version group": {Product: "x", Library: true, Pattern: "^x ", Source: "https://example.com"},
		"with a cookie too": {Product: "x", Library: true, Cookie: true, Pattern: "^x (\\d+)", Version: 1,
			Source: "https://example.com"},
	} {
		if err := (productFingerprints{Fingerprints: []productFingerprint{f}}).validate(); err == nil {
			t.Errorf("a library fingerprint %s was accepted", name)
		}
	}
	libraries := 0
	for _, f := range loadProductFingerprints().Fingerprints {
		if !f.Library {
			continue
		}
		libraries++
		// the pattern begins with the key the crawler's rules name the
		// library by, and reads only a value the crawler writes
		key, _, _ := strings.Cut(strings.TrimPrefix(f.Pattern, "^"), " ")
		value, ok := semantics.LibraryValue(key, "1.2.3")
		if !ok || !strings.HasPrefix(f.Pattern, "^"+key+" ") {
			t.Errorf("%s: the pattern %q does not begin with a library's key", f.Product, f.Pattern)
			continue
		}
		if p := libraryProducts([]string{value}); len(p) != 1 || p[0].Product != f.Product || p[0].Version != "1.2.3" {
			t.Errorf("%s: %q identified %+v", f.Product, value, p)
		}
	}
	if libraries == 0 {
		t.Error("the catalog has no library fingerprint")
	}
	if p := libraryProducts([]string{"jquery 3.6.0", "jquery 3.6.0", "jquery 1.12.4", "unknown 1.0"}); len(p) != 2 {
		t.Errorf("each product and version once: %+v", p)
	}
}

// What the engine stores is what the lenses identify: the same software
// from a service's headers and from a page's headers, generator and
// libraries, each under the CPE name the vulnerability catalog gives it.
func TestProductsToStore(t *testing.T) {
	labels := func(found []IdentifiedProduct) []string {
		var out []string
		for _, p := range found {
			out = append(out, p.Label())
		}
		slices.Sort(out)
		return out
	}

	svc := ServiceProducts("web-service", "", map[string][]string{"Server": {"nginx/1.24.0"},
		"X-Powered-By": {"PHP/8.2.12"}})
	if got := labels(svc); !slices.Equal(got, []string{"PHP 8.2.12", "nginx 1.24.0"}) {
		t.Errorf("a service's products = %v", got)
	}
	page := PageProducts(map[string][]string{"server": {"nginx"}}, "Example CMS 4.2",
		[]string{"jquery 3.6.0", "angularjs 1.8.3"})
	if got := labels(page); !slices.Equal(got, []string{"AngularJS 1.8.3", "Example CMS 4.2", "jQuery 3.6.0", "nginx"}) {
		t.Errorf("a page's products = %v", got)
	}
	if got := PageProducts(nil, "", nil); len(got) != 0 {
		t.Errorf("a page that names nothing = %v", got)
	}

	for _, p := range append(svc, page...) {
		cpe, ok := p.CPEName()
		switch p.Product {
		case "Example CMS":
			// a generator's own words name no product the catalog knows
			if ok {
				t.Errorf("%s has the CPE name %q", p.Product, cpe)
			}
		default:
			if !ok || !strings.HasPrefix(cpe, "cpe:2.3:a:") {
				t.Errorf("%s: CPE name %q %v", p.Product, cpe, ok)
			}
		}
	}
}

// The software a service runs is what its own headers name and the products
// stored for it, which also hold what its crawled pages named; software
// named both ways is counted once.
func TestServiceRuns(t *testing.T) {
	s := ExposedService{
		Identified: []IdentifiedProduct{{Product: "nginx", Version: "1.24.0"}, {Product: "PHP"}},
		// a product is stored beside its release
		Products: []string{"nginx 1.24.0", "nginx", "PHP", "jQuery", "jQuery 3.6.0", "Bootstrap 4.6.2", "Bootstrap",
			"CKEditor"},
	}
	if got, want := s.Runs(), []string{"nginx 1.24.0", "PHP", "jQuery 3.6.0", "Bootstrap 4.6.2",
		"CKEditor"}; !slices.Equal(got, want) {
		t.Errorf("runs %v, want %v", got, want)
	}
	if got := (ExposedService{}).Runs(); len(got) != 0 {
		t.Errorf("a service that names nothing runs %v", got)
	}
}
