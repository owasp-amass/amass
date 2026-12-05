// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scope

import (
	"testing"

	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

func TestAddDomainLeadingDot(t *testing.T) {
	s := New(nil).(*Scope)

	if !s.AddDomain(".example.com") {
		t.Fatal("AddDomain(\".example.com\") wanted true")
	}
	if _, conf := s.matchesDomain(&oamdns.FQDN{Name: "www.example.com"}); conf == 0 {
		t.Error("www.example.com wanted in scope for a leading-dot domain")
	}
	if _, conf := s.matchesDomain(&oamdns.FQDN{Name: "notexample.com"}); conf != 0 {
		t.Error("notexample.com wanted out of scope")
	}
}

func TestBlacklistLeadingDot(t *testing.T) {
	s := New(nil).(*Scope)
	s.AddBlacklist(".dev.example.com")

	tests := []struct {
		fqdn string
		want bool
	}{
		{"dev.example.com", true},
		{"api.dev.example.com", true},
		{"www.example.com", false},
	}
	for _, tt := range tests {
		if got := s.IsBlacklisted(&oamdns.FQDN{Name: tt.fqdn}); got != tt.want {
			t.Errorf("IsBlacklisted(%s) = %v, wanted %v", tt.fqdn, got, tt.want)
		}
	}
}
