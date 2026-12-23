// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// vendorKindRank is a vendor heading's place among them: that of the longest
// entry of lens.json's vendor_order it starts with, or after them all.
func vendorKindRank(kind string) int {
	order := loadLensRules().VendorOrder
	rank, longest := len(order), 0
	for i, prefix := range order {
		if len(prefix) > longest && strings.HasPrefix(kind, prefix) {
			rank, longest = i, len(prefix)
		}
	}
	return rank
}

// orderVendors puts the vendors the subject depends on most first, by
// heading, keeping each heading's together and in the order they are in.
func orderVendors(vendors []VendorUse) {
	first := map[string]int{}
	for i, v := range vendors {
		if _, ok := first[v.Kind]; !ok {
			first[v.Kind] = i
		}
	}
	sort.SliceStable(vendors, func(i, j int) bool {
		a, b := vendors[i].Kind, vendors[j].Kind
		if ra, rb := vendorKindRank(a), vendorKindRank(b); ra != rb {
			return ra < rb
		}
		return first[a] < first[b]
	})
}

// briefVendors is how many vendors of each heading a brief report names.
const briefVendors = 3

// Shortened returns the report with the first few vendors of each heading,
// and what it leaves out, by heading. A report already that short is
// returned as it is, with "".
func (r ThirdPartyReport) Shortened() (ThirdPartyReport, string) {
	kept := map[string]int{}
	out := make([]VendorUse, 0, len(r.Vendors))
	left := map[string]int{}
	var kinds []string
	for _, v := range r.Vendors {
		if kept[v.Kind] < briefVendors {
			kept[v.Kind]++
			out = append(out, v)
			continue
		}
		if left[v.Kind]++; left[v.Kind] == 1 {
			kinds = append(kinds, v.Kind)
		}
	}
	if len(kinds) == 0 {
		return r, ""
	}

	total := 0
	parts := make([]string, 0, len(kinds))
	for _, k := range kinds {
		total += left[k]
		parts = append(parts, fmt.Sprintf("%d of %q", left[k], k))
	}
	r.Vendors = slices.Clip(out)
	return r, fmt.Sprintf("%d more vendor(s) are left out: %s.", total, strings.Join(parts, "; "))
}
