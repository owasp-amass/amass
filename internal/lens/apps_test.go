// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// appsFixture is the vendor fixture with the files of www.owasp.org: an
// apple-app-site-association file declaring an Apple app a store lists
// OWASP as making (two releases) and an Android app no store lists, a home
// page whose status page reports two components, and a subprocessor list.
func appsFixture() graphtest.VendorGraph {
	g := graphtest.VendorFixture()
	add := func(id, typ, key string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: key, Content: content}
	}
	link := func(from, label, to string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: "SimpleRelation"})
	}
	page := func(id, raw, path string) {
		add(id, "URL", raw, map[string]any{"url": raw, "host": "www.owasp.org", "path": path})
		link(id, "domain", "www.owasp.org")
	}

	page("aasa", "https://www.owasp.org/.well-known/apple-app-site-association", "/.well-known/apple-app-site-association")
	page("home", "https://www.owasp.org/", "/")
	page("subs", "https://www.owasp.org/legal/subprocessors", "/legal/subprocessors")
	add("apple-id", "Identifier", "apple_app:ABCDE12345.org.owasp.app",
		map[string]any{"unique_id": "apple_app:ABCDE12345.org.owasp.app", "id": "ABCDE12345.org.owasp.app",
			"id_type": fingerprint.AppleApp})
	add("android-id", "Identifier", "android_app:org.owasp.app",
		map[string]any{"unique_id": "android_app:org.owasp.app", "id": "org.owasp.app", "id_type": fingerprint.AndroidApp})
	add("app", "Product", "apple_app:1234567890", map[string]any{"unique_id": "apple_app:1234567890",
		"product_name": "OWASP App", "product_type": semantics.AppStoreCatalog().ProductType, "category": "Education"})
	add("r1", "ProductRelease", "OWASP App 1.0", map[string]any{"name": "OWASP App 1.0",
		"release_date": "2026-01-05T08:00:00Z"})
	add("r2", "ProductRelease", "OWASP App 2.0", map[string]any{"name": "OWASP App 2.0",
		"release_date": "2026-06-01T08:00:00Z"})
	add("acme-cloud", "Organization", "Acme Cloud Inc", map[string]any{"name": "Acme Cloud Inc"})
	link("aasa", "fingerprint", "apple-id")
	link("aasa", "fingerprint", "android-id")
	link("app", "id", "apple-id")
	link("app", "manufacturer", "owasp")
	link("app", "release", "r2")
	link("app", "release", "r1")
	link("subs", semantics.SubprocessorRelation, "acme-cloud")

	g.EvidenceByID = map[string][]graph.Evidence{"home": {
		{Kind: "property", Property: map[string]any{"property_name": semantics.StatusComponentProperty,
			"property_value": "Sign-in"}},
		{Kind: "property", Property: map[string]any{"property_name": semantics.StatusComponentProperty,
			"property_value": "API"}},
	}}
	return g
}

// The apps lens lists the apps the subject's sites declare, filled from the
// store listing of the one a store lists, with its latest release.
func TestAppsLens(t *testing.T) {
	g := appsFixture()
	r, err := FindApps(context.Background(), g, graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		g.Assets["owasp"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Apps) != 2 {
		t.Fatalf("apps = %+v", r.Apps)
	}
	android, apple := r.Apps[0], r.Apps[1]
	if android.Store != fingerprint.AndroidApp || android.ID != "org.owasp.app" || android.Name != "" ||
		!slices.Equal(android.Sites, []string{"www.owasp.org"}) {
		t.Errorf("android app = %+v", android)
	}
	if apple.Store != fingerprint.AppleApp || apple.ID != "ABCDE12345.org.owasp.app" || apple.Name != "OWASP App" ||
		apple.Category != "Education" || apple.Maker != "OWASP Foundation" || apple.Release != "OWASP App 2.0" ||
		!slices.Equal(apple.Sites, []string{"www.owasp.org"}) {
		t.Errorf("apple app = %+v", apple)
	}

	text := r.Text()
	for _, want := range []string{"2 app(s)", "Android app org.owasp.app; declared by www.owasp.org",
		"Apple app ABCDE12345.org.owasp.app: OWASP App, by OWASP Foundation; latest release OWASP App 2.0 (2026-06-01)"} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
	if l, ok := SubjectLensNamed("apps"); !ok || l.Name != LensApps {
		t.Error("the apps lens is not registered")
	}
}

// The web lens reports the components the subject's status page reports.
func TestWebLensStatusPages(t *testing.T) {
	g := appsFixture()
	r, err := FindWeb(context.Background(), g, graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		g.Assets["owasp"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	want := []WebStatusPage{{Host: "www.owasp.org", Components: []string{"API", "Sign-in"}}}
	if len(r.StatusPages) != 1 || r.StatusPages[0].Host != want[0].Host ||
		!slices.Equal(r.StatusPages[0].Components, want[0].Components) {
		t.Fatalf("status pages = %+v", r.StatusPages)
	}
	if text := r.Text(); !strings.Contains(text, "Status page at www.owasp.org reports 2 component(s): API, Sign-in") {
		t.Errorf("text lacks the status page:\n%s", text)
	}
}

// A page's declarations are its status components and the subprocessors it
// names; an organization's are the pages that name it.
func TestDeclarationsOf(t *testing.T) {
	g := appsFixture()
	ctx := context.Background()

	home := DeclarationsOf(ctx, g, g.Assets["home"], nil)
	if home == nil || !slices.Equal(home.StatusComponents, []string{"API", "Sign-in"}) || len(home.Subprocessors) != 0 {
		t.Errorf("home page = %+v", home)
	}
	subs := DeclarationsOf(ctx, g, g.Assets["subs"], nil)
	if subs == nil || len(subs.Subprocessors) != 1 || subs.Subprocessors[0].ID != "acme-cloud" {
		t.Errorf("subprocessor list = %+v", subs)
	}
	vendor := DeclarationsOf(ctx, g, g.Assets["acme-cloud"], nil)
	if vendor == nil || len(vendor.NamedBy) != 1 || vendor.NamedBy[0].Label != "https://www.owasp.org/legal/subprocessors" {
		t.Errorf("vendor = %+v", vendor)
	}
	for _, id := range []string{"aasa", "owasp", "www.owasp.org"} {
		if d := DeclarationsOf(ctx, g, g.Assets[id], nil); d != nil {
			t.Errorf("%s declares %+v", id, d)
		}
	}
}
