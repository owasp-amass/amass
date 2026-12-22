// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"net/netip"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// A vendor is listed by its name without the copyright wording a banner
// puts around it, and a role a certificate names is no vendor.
func TestPartyName(t *testing.T) {
	for in, want := range map[string]string{
		"Acme Networks":                  "Acme Networks",
		"copyright c 2026 acme networks": "acme networks",
		"Copyright (c) 2019-2026 Acme Networks, Inc. All rights reserved.": "Acme Networks, Inc",
		"© 2026 Acme Networks": "Acme Networks",
		"system:nodes":         "",
		"system:masters":       "",
		"acme.example":         "acme.example",
	} {
		if got := partyName(in); got != want {
			t.Errorf("partyName(%q) = %q, want %q", in, got, want)
		}
	}

	v := vendorSet{}
	v.add("system:nodes", "", "Network: services", "FQDN port", graph.Asset{ID: "a", Type: "FQDN", Key: "a.example"}, nil)
	if len(v) != 0 {
		t.Errorf("a role was listed as a vendor: %+v", v)
	}
}

// One party's several domains, as a Content-Security-Policy lists them,
// are one vendor named by the shortest; a short label or another kind is
// left alone, and so is a vendor named by an organization.
func TestMergeDomainVendors(t *testing.T) {
	const csp, dns = "WEB: allowed", "DNS: FQDNs"
	v := vendorSet{}
	user := func(n string) graph.Asset { return graph.Asset{ID: n, Type: "FQDN", Key: n} }
	v.add("acmechat.example", "", csp, "Service content_source", user("www.owasp.org"), nil)
	v.add("acmechat-files-1.example", "", csp, "Service content_source", user("www.owasp.org"), nil)
	v.add("acmechat-files-2.example", "", csp, "Service content_source", user("portal.owasp.org"), nil)
	v.add("acmechatcdn.example", "", csp, "Service content_source", user("docs.owasp.org"), nil)
	v.add("ab.example", "", csp, "Service content_source", user("www.owasp.org"), nil)
	v.add("abc.example", "", csp, "Service content_source", user("www.owasp.org"), nil)
	v.add("acmechat-dns.example", "", dns, "FQDN dns_record", user("www.owasp.org"), nil)
	v.add("Zeta Messaging Inc", "org-1", csp, "Service content_source", user("www.owasp.org"), nil)

	mergeDomainVendors(v)
	got := map[string]int{}
	for _, use := range v {
		got[use.Kind+" "+use.Vendor] = use.Assets
	}
	want := map[string]int{csp + " acmechat.example": 3, csp + " ab.example": 1, csp + " abc.example": 1,
		dns + " acmechat-dns.example": 1, csp + " Zeta Messaging Inc": 1}
	if len(got) != len(want) {
		t.Errorf("vendors = %v, want %v", got, want)
	}
	for k, n := range want {
		if got[k] != n {
			t.Errorf("%s: %d asset(s), want %d (%v)", k, got[k], n, got)
		}
	}
}

// A network with no stored holder is never named by its range: inside the
// subject's own networks it is the subject's, elsewhere its holder is
// unknown. A registration record with no organization is named by the
// autonomous system it registers.
func TestFallbackNamesNoRange(t *testing.T) {
	d := dependencyScan{w: &lensWalker{}, ownNets: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}}
	block := func(cidr string) graph.Asset {
		return graph.Asset{ID: cidr, Type: "Netblock", Key: cidr, Content: map[string]any{"cidr": cidr}}
	}

	if name, _, own, _, err := d.fallbackName([]graph.Asset{block("198.51.100.128/25")}); err != nil || !own ||
		name != "" {
		t.Errorf("a block inside its own network: %q, own %v, %v", name, own, err)
	}
	if name, _, own, _, err := d.fallbackName([]graph.Asset{block("203.0.113.0/24")}); err != nil || own ||
		name != UnattributedAddresses {
		t.Errorf("a block of no known holder: %q, own %v, %v", name, own, err)
	}
	rec := graph.Asset{ID: "rec", Type: "AutnumRecord", Key: "EXAMPLE-AS",
		Content: map[string]any{"handle": "EXAMPLE-AS", "name": "EXAMPLE-AS", "number": 64500}}
	if name, _, _, _, err := d.fallbackName([]graph.Asset{rec}); err != nil || name != "AS64500 (EXAMPLE-AS)" {
		t.Errorf("a registration record: %q, %v", name, err)
	}
}
