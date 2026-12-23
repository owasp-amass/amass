// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package export

import (
	"strconv"
	"testing"
)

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

// A finding's fingerprint does not change from one release to the next:
// what was sent somewhere under it would be sent again.
func TestIdentify(t *testing.T) {
	findings := []Finding{
		{Lens: "vulns", Kind: "known_vulnerability", Asset: "nginx 1.18.0", AssetType: "Product",
			Via: "www.acme.example:443", Vulnerability: "cve-2021-23017"},
		{Lens: "exposure", Kind: "remote_access", Asset: "3389/tcp", AssetType: "Service", Via: "198.51.100.7"},
		{Lens: "people", Kind: "named_staff", Asset: "Pat Example", AssetType: "Person"},
		{Lens: "people", Kind: "named_staff", Asset: "Sam Example", AssetType: "Person"},
	}
	named := Identify("Organization", "Acme Example", findings)
	if n := named[0]; n.Fingerprint != "380bd260b0eab8c29f44faa5a8cc51a9f887c260520781826076a973f28e9a5c" ||
		n.Rule != "CVE-2021-23017" || n.Asset != "nginx 1.18.0" || n.Kind != "software" {
		t.Errorf("the vulnerability: %+v", n)
	}
	if n := named[1]; n.Asset != "198.51.100.7:3389" || n.Kind != "service" || n.Rule != "exposure/remote_access" {
		t.Errorf("the service: %+v", n)
	}
	if a, b := named[2], named[3]; a.Asset != "" || b.Asset != "" || a.Kind != "" || a.Fingerprint == b.Fingerprint ||
		len(a.Fingerprint) != 64 {
		t.Errorf("two people: %+v %+v", a, b)
	}
	// the same person under another name is the same finding: the name is
	// no part of what tells it apart
	findings[2].Asset = "Somebody Else"
	if again := Identify("Organization", "Acme Example", findings); again[2].Fingerprint != named[2].Fingerprint {
		t.Error("a person's name is part of a fingerprint")
	}
	if other := Identify("Organization", "Acme Holdings", findings); other[0].Fingerprint == named[0].Fingerprint {
		t.Error("two subjects share a fingerprint")
	}
}

// The host a finding is held to a scope by is its asset, the host of its
// service or web address, or what it is reached through; a finding about
// no host has none.
func TestHostOf(t *testing.T) {
	findings := []Finding{
		{Asset: "vpn.acme.example", AssetType: "FQDN"},
		{Asset: "198.51.100.7", AssetType: "IPAddress"},
		{Asset: "3389/tcp", AssetType: "Service", Via: "rdp.acme.example"},
		{Asset: "443/tcp", AssetType: "Service", Via: "2001:db8::10"},
		{Asset: "https://Shop.acme.example:8443/cart", AssetType: "URL"},
		{Asset: "nginx 1.18.0", AssetType: "Product", Via: "www.acme.example:443"},
		{Asset: "OpenSSH 8.9", AssetType: "Product", Via: "198.51.100.9"},
		{Asset: "Acme Example", AssetType: "Organization"},
		{Asset: "a person", AssetType: "Person", Via: "files.acme.example"},
		{Count: 12},
		{Asset: "acme-backups", AssetType: "CloudResource", Via: "a bucket nobody holds"},
	}
	want := []string{"vpn.acme.example", "198.51.100.7", "rdp.acme.example", "2001:db8::10", "shop.acme.example",
		"www.acme.example", "198.51.100.9", "", "files.acme.example", "", ""}
	named := Identify("Organization", "Acme Example", findings)
	for i, f := range findings {
		if got := HostOf(named[i], f); got != want[i] {
			t.Errorf("the host of %+v: %q, want %q", f, got, want[i])
		}
	}
}

// A vulnerability's record is read at one place when it is a CVE, and a
// technique at MITRE's; a tactic and no ID have no page of a technique.
func TestReferenceURLs(t *testing.T) {
	for id, want := range map[string]string{
		" cve-2021-23017 ":    "https://www.cve.org/CVERecord?id=CVE-2021-23017",
		"GHSA-xxxx-yyyy-zzzz": "",
		"":                    "",
	} {
		if got := VulnerabilityURL(id); got != want {
			t.Errorf("the record of %q: %q, want %q", id, got, want)
		}
	}
	for id, want := range map[string]string{
		"T1133":     "https://attack.mitre.org/techniques/T1133/",
		"t1021.001": "https://attack.mitre.org/techniques/T1021/001/",
		"TA0008":    "",
		" ":         "",
	} {
		if got := TechniqueURL(id); got != want {
			t.Errorf("the page of %q: %q, want %q", id, got, want)
		}
	}
}

// A service is split into its host, protocol and port, however the
// inventory wrote it; what is no service is not.
func TestServiceParts(t *testing.T) {
	for written, want := range map[string]string{
		"www.acme.example:443":     "www.acme.example tcp 443",
		" 198.51.100.7:3389 ":      "198.51.100.7 tcp 3389",
		"ns.acme.example:UDP:53":   "ns.acme.example udp 53",
		"[2001:db8::10]:443":       "2001:db8::10 tcp 443",
		"[2001:db8::10]:udp:53":    "2001:db8::10 udp 53",
		"www.acme.example":         "",
		"198.51.100.7":             "",
		"2001:db8::10":             "",
		"www.acme.example:https":   "",
		"www.acme.example:0":       "",
		"https://www.acme.example": "",
		"":                         "",
	} {
		host, protocol, port, ok := ServiceParts(written)
		got := ""
		if ok {
			got = host + " " + protocol + " " + strconv.Itoa(port)
		}
		if got != want {
			t.Errorf("the parts of %q: %q, want %q", written, got, want)
		}
	}
}
