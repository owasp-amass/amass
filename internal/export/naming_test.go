// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package export

import "testing"

// What reads as a service, how a finding's port and host are written as
// one, what an unnamed thing reads as, and which types are never named.
func TestNaming(t *testing.T) {
	for written, want := range map[string]bool{"www.acme.example:443": true, "www.acme.example:udp:53": true,
		"[2001:db8::10]:443": true, "2001:db8::10": false, "www.acme.example": false, "svc-web": false,
		"https://www.acme.example:8443/x": false, "www.acme.example:https": false, "198.51.100.10:22": true} {
		if got := IsService(written); got != want {
			t.Errorf("IsService(%q) = %v", written, got)
		}
	}
	for want, got := range map[string]string{
		"198.51.100.7:3389":       ServiceLabel("3389/tcp", "198.51.100.7"),
		"www.acme.example:udp:53": ServiceLabel("53/UDP", "www.acme.example"),
		"[2001:db8::10]:443":      ServiceLabel("443", "2001:db8::10"),
		"www.acme.example:8443":   ServiceLabel("www.acme.example:8443", "198.51.100.7"),
		"": ServiceLabel("3389/tcp", "") + ServiceLabel("svc-web", "www.acme.example") +
			ServiceLabel("443/tcp", "www.acme.example:8443"),
	} {
		if got != want {
			t.Errorf("ServiceLabel gave %q, want %q", got, want)
		}
	}
	for written, want := range map[string]string{"www.acme.example:443": "www.acme.example",
		"[2001:db8::10]:udp:53": "2001:db8::10", "198.51.100.7:22": "198.51.100.7", "[broken": ""} {
		if got := ServiceHost(written); got != want {
			t.Errorf("ServiceHost(%q) = %q", written, got)
		}
	}
	for written, want := range map[string]string{"198.51.100.10": "address", "2001:db8::10": "address",
		"www.acme.example:443": "service", "www.acme.example": "name", "nginx": "", "svc-web": "", "": "",
		"https://www.acme.example/x": "", "nginx 1.18.0": ""} {
		if got := WrittenKind(written); got != want {
			t.Errorf("WrittenKind(%q) = %q, want %q", written, got, want)
		}
	}
	if kind, ok := TypeKind("FQDN"); !ok || kind != "name" {
		t.Errorf("an FQDN is a %q, %v", kind, ok)
	}
	for _, personal := range []string{"Person", "ContactRecord", "Phone", "Location", "Identifier", ""} {
		if kind, ok := TypeKind(personal); ok {
			t.Errorf("a %s may be named, as a %s", personal, kind)
		}
	}
}
