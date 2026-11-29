// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support_test

import (
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

func TestTieFootprint(t *testing.T) {
	f := support.Footprint{"example.com"}
	for body, want := range map[string]string{
		`{"blog":"https:\/\/docs.example.com\/x"}`: "example.com",
		`mail me at jane@example.com`:              "jane@example.com",
		`I work at example.com`:                    "example.com",
		`nothing at example.org`:                   "",
	} {
		if got, _, _ := support.ProfileTie(nil, f, body); got != want {
			t.Errorf("ProfileTie(%q) = %q, want %q", body, got, want)
		}
	}
}

// What a profile says of itself ties it to the scope too: an in-scope phone
// number, or an in-scope organization's exact name. A near name does not.
func TestTieScope(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.Scope().AddDomain("example.com")
	sess.Config().Scope.Phones = append(sess.Config().Scope.Phones, "+44 20 7946 0123")
	sess.Scope().Add(&oamorg.Organization{Name: "Utica Products"})
	f := support.Footprint{"example.com"}

	for body, want := range map[string]struct {
		by   string
		conf int
	}{
		`{"bio":"Call us at +44 20 7946 0123"}`:          {"+442079460123", support.TiePhone},
		`{"company":"Utica Products"}`:                   {"Utica Products", support.TieOrgName},
		`{"company":"Utica Products Overseas Holdings"}`: {"", 0},
		`{"bio":"https://www.example.com"}`:              {"example.com", support.TieURL},
	} {
		if by, _, conf := support.ProfileTie(sess.Scope(), f, body); by != want.by || conf != want.conf {
			t.Errorf("ProfileTie(%s) = %q, %d, want %q, %d", body, by, conf, want.by, want.conf)
		}
	}
}
