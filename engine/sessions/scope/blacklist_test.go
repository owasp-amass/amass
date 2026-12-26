// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scope

import (
	"testing"

	oam "github.com/owasp-amass/open-asset-model"
	oamcert "github.com/owasp-amass/open-asset-model/certificate"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

func TestAddBlacklist(t *testing.T) {
	s := Scope{
		blacklist: make(map[string]bool),
	}

	s.AddBlacklist("blocked.example.com")
	s.AddBlacklist("evil.test.org")

	if len(s.blacklist) != 2 {
		t.Errorf("Expected 2 entries in blacklist, got %d", len(s.blacklist))
	}

	if !s.blacklist["blocked.example.com"] {
		t.Error("Expected 'blocked.example.com' to be in blacklist")
	}

	if !s.blacklist["evil.test.org"] {
		t.Error("Expected 'evil.test.org' to be in blacklist")
	}
}

func TestIsBlacklisted(t *testing.T) {
	s := Scope{
		blacklist: make(map[string]bool),
	}

	s.AddBlacklist("blocked.example.com")
	s.AddBlacklist("evil.test.org")

	tests := []struct {
		name     string
		fqdn     string
		expected bool
	}{
		{"exact match", "blocked.example.com", true},
		{"subdomain of blacklisted", "sub.blocked.example.com", true},
		{"deep subdomain", "deep.sub.blocked.example.com", true},
		{"not blacklisted", "allowed.example.com", false},
		{"similar but not matching", "notblocked.example.com", false},
		{"different domain", "example.org", false},
		{"other blacklisted", "evil.test.org", true},
		{"subdomain of other blacklisted", "www.evil.test.org", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fqdn := &oamdns.FQDN{Name: tt.fqdn}
			result := s.IsBlacklisted(fqdn)
			if result != tt.expected {
				t.Errorf("IsBlacklisted(%s) = %v, expected %v", tt.fqdn, result, tt.expected)
			}
		})
	}
}

// What is about a blacklisted name is as blacklisted as the name, and none
// of it is in the scope or enters it.
func TestBlacklistKeepsAssetsOutOfTheScope(t *testing.T) {
	sc := New(nil).(*Scope)
	sc.AddBlacklist("blocked.example.com")
	sc.AddBlacklist("example.net")
	sc.AddDomain("example.com")

	about := func(name string) []oam.Asset {
		return []oam.Asset{
			&oamdns.FQDN{Name: name},
			&oamurl.URL{Raw: "https://" + name + "/", Scheme: "https", Host: name, Path: "/"},
			&oamgen.Identifier{UniqueID: "email:info@" + name, ID: "info@" + name, Type: oamgen.EmailAddress},
			&oamreg.DomainRecord{Domain: name},
			&oamcert.TLSCertificate{SerialNumber: "1", SubjectCommonName: name},
		}
	}
	for name, blocked := range map[string]bool{"blocked.example.com": true, "sub.BLOCKED.example.com": true,
		"example.net": true, "allowed.example.com": false, "notblocked.example.com": false} {
		for _, a := range about(name) {
			if got := sc.IsBlacklisted(a); got != blocked {
				t.Errorf("%s %s: blacklisted = %v, want %v", a.AssetType(), name, got, blocked)
			}
			if _, conf := sc.IsAssetInScope(a, 0); (conf > 0) == blocked {
				t.Errorf("%s %s: in scope with confidence %d, want blacklisted = %v", a.AssetType(), name, conf, blocked)
			}
		}
	}

	for _, a := range about("example.net") {
		if sc.Add(a) {
			t.Errorf("a blacklisted domain entered the scope through its %s", a.AssetType())
		}
	}
	if got := sc.Domains(); len(got) != 1 || got[0] != "example.com" {
		t.Errorf("the scope's domains = %v", got)
	}
}
