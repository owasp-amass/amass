// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"strings"
	"testing"

	oam "github.com/owasp-amass/open-asset-model"
)

// Every heading the vendors lens can give has a place in vendor_order, and
// what the subject depends on most comes first.
func TestVendorOrderCoversTheHeadings(t *testing.T) {
	kinds := []string{KindVerification, KindSPF, KindDocument, loadLensRules().ContactMailboxKind}
	for _, r := range oam.RelationshipMeanings() {
		if r.Attribution != oam.ThirdParty {
			continue
		}
		if k := vendorKindOf(r.Label); k != "" {
			kinds = append(kinds, k)
		} else {
			kinds = append(kinds, dependencyKind(string(r.Purpose), string(r.Destination)))
		}
	}
	last := len(loadLensRules().VendorOrder)
	for _, k := range kinds {
		if vendorKindRank(k) == last {
			t.Errorf("heading %q has no place in vendor_order", k)
		}
	}
	csp := vendorKindOf("content_source")
	if vendorKindRank("DNS: FQDNs") != 0 || vendorKindRank(csp) != last-1 {
		t.Errorf("DNS ranks %d and content sources %d of %d", vendorKindRank("DNS: FQDNs"), vendorKindRank(csp), last)
	}
}

// A shortened report keeps the first few vendors of each heading and says
// how many it leaves out.
func TestShortenedVendors(t *testing.T) {
	r := ThirdPartyReport{}
	csp := vendorKindOf("content_source")
	for _, v := range []string{"a", "b", "c", "d", "e"} {
		r.Vendors = append(r.Vendors, VendorUse{Vendor: v, Kind: csp})
	}
	r.Vendors = append(r.Vendors, VendorUse{Vendor: "dns", Kind: "DNS: FQDNs"})
	orderVendors(r.Vendors)
	if r.Vendors[0].Vendor != "dns" || r.Vendors[1].Vendor != "a" || r.Vendors[5].Vendor != "e" {
		t.Fatalf("order = %+v", r.Vendors)
	}

	short, left := r.Shortened()
	if len(short.Vendors) != 4 || len(r.Vendors) != 6 || !strings.Contains(left, "2 more vendor(s)") ||
		!strings.Contains(left, csp) {
		t.Errorf("shortened = %+v, left %q", short.Vendors, left)
	}
	if same, left := short.Shortened(); len(same.Vendors) != 4 || left != "" {
		t.Errorf("a short report was cut again: %+v, %q", same.Vendors, left)
	}
}
