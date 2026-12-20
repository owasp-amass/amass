// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package product

import (
	"slices"

	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/lens"
	dbt "github.com/owasp-amass/asset-db/types"
	oamgen "github.com/owasp-amass/open-asset-model/general"
)

// usedRelation is the Open Asset Model relation from a Service to the
// software it runs.
const usedRelation = "product_used"

// LinkUsed records the software identified as running behind a service:
// svc --product_used--> Product always, and svc --product_used-->
// ProductRelease as well when the version is known, so the service leads
// straight to the product whatever release it runs. Only a product the
// vulnerability catalog gives a CPE name is stored, since a Product is
// stored under that name; the rest stay identified when a lens is asked.
// What is identified as part of a larger product is stored as that product,
// without a version (lens.IdentifiedProduct.Stored). A product named both
// with and without a version is stored with it, and each product and
// version once. It returns how many products it linked, and the assets
// created or reused for them, for the caller to dispatch.
func LinkUsed(sess et.Session, svc *dbt.Entity, found []lens.IdentifiedProduct, src *et.Source) (int, []*dbt.Entity) {
	var out []*dbt.Entity
	linked := 0
	done := map[string]bool{}
	for _, p := range found {
		name, version := p.Stored()
		cpe, ok := p.CPEName()
		if !ok || done[name+"|"+version] || (version == "" && slices.ContainsFunc(found, func(o lens.IdentifiedProduct) bool {
			n, v := o.Stored()
			return n == name && v != ""
		})) {
			continue
		}
		done[name+"|"+version] = true
		res, err := CreateProductAsset(sess, svc, &oamgen.SimpleRelation{Name: usedRelation}, Software{
			CPE:     cpe,
			Name:    name,
			Vendor:  p.Vendor,
			Version: version,
		}, src)
		if err != nil || res == nil {
			continue
		}
		// CreateProductAsset linked the release; the product is linked too
		if res.Release != nil && res.Product != nil {
			_ = link(sess, svc, &oamgen.SimpleRelation{Name: usedRelation}, res.Product, src)
		}
		linked++
		for _, ent := range []*dbt.Entity{res.Product, res.Release, res.Manufacturer} {
			if ent != nil {
				out = append(out, ent)
			}
		}
	}
	return linked, out
}
