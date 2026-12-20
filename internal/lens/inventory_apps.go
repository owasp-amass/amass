// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"slices"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/inventory"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// appFilePaths are the paths of the files a site declares its apps in:
// the app-association files and the web app manifest's catalog paths.
func appFilePaths() []string {
	c := semantics.WebFilesCatalog()
	return slices.Concat(c.AppAssociation.AndroidPaths, c.AppAssociation.ApplePaths, c.Manifest.Paths)
}

// apps adds the mobile apps of the subject: the apps its sites' app files
// declare, and the apps a store lists one of its products as. Only those
// files and products are read for them, not every page.
func (c *inventoryCollector) apps(w *lensWalker, owned map[string]graph.Asset, order []string) error {
	paths := appFilePaths()
	productType := semantics.AppStoreCatalog().ProductType
	for _, id := range order {
		a := owned[id]
		label := ""
		switch {
		case a.Type == "URL" && slices.Contains(paths, graph.ContentString(a, "path")):
			label = "fingerprint"
		case a.Type == "Product" && graph.ContentString(a, "product_type") == productType:
			label = "id"
		default:
			continue
		}
		if w.outOfReads() {
			w.truncate("database read limit")
			return nil
		}
		edges, err := w.neighbors(a.ID)
		if err != nil {
			return err
		}
		for _, e := range edges {
			if e.FromID != a.ID || e.Label != label {
				continue
			}
			ident, err := w.asset(e.ToID)
			if err != nil {
				return err
			}
			if ident.Type == "Identifier" && appStores[graph.ContentString(ident, "id_type")] {
				c.add(inventory.App, ident, graph.ContentString(ident, "id"), false)
			}
		}
	}
	return nil
}
