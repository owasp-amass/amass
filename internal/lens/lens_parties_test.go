// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/registrant"
)

// A private or reserved address or range is no one's on the Internet, so it
// names no party and no vendor; a documentation range is not reserved here.
func TestReservedAsset(t *testing.T) {
	for _, c := range []struct {
		typ, field, value string
		want              bool
	}{
		{"IPAddress", "address", "10.3.40.22", true},
		{"IPAddress", "address", "192.168.25.89", true},
		{"IPAddress", "address", "100.64.0.1", true},
		{"IPAddress", "address", "203.0.113.5", false},
		{"Netblock", "cidr", "10.0.0.0/8", true},
		{"Netblock", "cidr", "192.168.0.0/16", true},
		{"Netblock", "cidr", "198.51.100.0/24", false},
		{"Netblock", "cidr", "2001:db8::/32", false},
		{"FQDN", "name", "www.acme.example", false},
	} {
		a := graph.Asset{ID: c.value, Type: c.typ, Content: map[string]any{c.field: c.value}}
		if got := reservedAsset(a); got != c.want {
			t.Errorf("reservedAsset(%s %s) = %v, want %v", c.typ, c.value, got, c.want)
		}
	}
}

// A contact reached only through a privacy service's mail domain names no
// party: the service stands in for the registrant.
func TestPrivacyMailDomainsNameNoParty(t *testing.T) {
	for domain, want := range map[string]bool{"domainsbyproxy.example": true, "dataprotected.example": true,
		"acme.example": false} {
		if got := registrant.IsPrivacyProxyName(domain); got != want {
			t.Errorf("IsPrivacyProxyName(%q) = %v, want %v", domain, got, want)
		}
	}
}
