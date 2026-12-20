// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graphtest

import (
	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// DeclaredFixture is the vendor fixture with the files of www.owasp.org: an
// apple-app-site-association file declaring an Apple app a store lists
// OWASP as making (two releases) and an Android app no store lists, a home
// page whose status page reports two components, and a subprocessor list.
func DeclaredFixture() VendorGraph {
	g := VendorFixture()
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
