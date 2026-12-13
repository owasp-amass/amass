// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package rdap

import (
	"errors"
	"fmt"
	"net/netip"
	"testing"

	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamnet "github.com/owasp-amass/open-asset-model/network"
)

// The owner pass never asks about a reverse-lookup zone as a domain, and
// hands a domain whose registry serves no RDAP to WHOIS.
func TestOwnerPassNames(t *testing.T) {
	for name, want := range map[string]bool{"2.0.192.in-addr.arpa": true, "8.b.d.0.1.0.0.2.ip6.arpa.": true, "arpa": true,
		"acme.example": false, "arpa.example": false} {
		if reverseZone(name) != want {
			t.Errorf("%s: a reverse-lookup zone %v", name, !want)
		}
	}
	noServer := fmt.Errorf("the registry did not answer: %w", errors.New("No RDAP servers found for 'acme.edu'"))
	if !noRDAPService(noServer) || noRDAPService(errors.New("the registry did not answer: timeout")) ||
		noRDAPService(nil) {
		t.Error("a registry with no RDAP service is not told apart")
	}
}

// The owner pass never asks a registry about a block of special-use
// addresses: no registry assigns one to an owner.
func TestOwnerPassSkipsSpecialUseBlocks(t *testing.T) {
	for _, cidr := range []string{"10.0.0.0/8", "192.168.1.0/24", "192.0.2.0/24", "203.0.113.0/24",
		"2001:db8::/32", "fe80::/10"} {
		if !unregistered(&oamnet.Netblock{CIDR: netip.MustParsePrefix(cidr), Type: "IPv4"}) {
			t.Errorf("%s would be looked up", cidr)
		}
	}
	if unregistered(&oamnet.Netblock{}) || unregistered(&oamdns.FQDN{Name: "acme.example"}) {
		t.Error("only a valid block of special-use addresses is skipped")
	}
}
