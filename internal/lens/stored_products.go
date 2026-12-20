// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import "github.com/owasp-amass/amass/v5/internal/vuln"

// The engine stores the software it identifies as Product and
// ProductRelease assets of the service that runs it. It identifies with the
// same catalogs and the same code the lenses read stored evidence with, so
// what is stored and what a lens computes never differ.

// ServiceProducts returns the software a service names in what its probe
// stored: its type, the banner it sent (output) and its response headers.
func ServiceProducts(serviceType, output string, headers map[string][]string) []IdentifiedProduct {
	return identifyProductsIn(serviceType, output, newHTTPAnswer(0, headers))
}

// PageProducts returns the software a crawled page names: what its answer's
// headers say, what the page names as its generator, and the libraries a
// browser found it running (each as its library property holds it).
func PageProducts(headers map[string][]string, generator string, libraries []string) []IdentifiedProduct {
	return crawledResponse{httpAnswer: newHTTPAnswer(0, headers), Generator: generator, Libraries: libraries}.products()
}

// CPEName returns the CPE name the vulnerability catalog identifies the
// product it is stored as by (Stored), which is what a Product asset is
// stored under. A product the catalog gives none is identified when asked
// and not stored.
func (p IdentifiedProduct) CPEName() (string, bool) {
	cat, err := vuln.LoadCatalog()
	if err != nil {
		return "", false
	}
	name, _ := p.Stored()
	return cat.CPEName(name)
}
