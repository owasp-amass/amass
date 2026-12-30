// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support_test

import (
	"testing"

	"github.com/owasp-amass/amass/v6/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	oamfile "github.com/owasp-amass/open-asset-model/file"
	"github.com/owasp-amass/open-asset-model/general"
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

// A page of a host in scope that links to a profile vouches for it, however
// the link is written; a page of any other host does not, and neither does
// a profile nobody links to. What a profile says of itself is never proof.
func TestProfileLinkedFromScope(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.Scope().AddDomain("example.com")
	e := &et.Event{Session: sess}
	link := func(name string) *general.SimpleRelation { return &general.SimpleRelation{Name: name} }
	page := func(home, linked string) {
		p := sess.Asset(t, support.RawURLToOAM(home))
		f := sess.Asset(t, &oamfile.File{URL: home, Name: "index.html", Type: "text/html"})
		sess.Edge(t, p, link("file"), f)
		sess.Edge(t, f, link("contains"), sess.Asset(t, support.RawURLToOAM(linked)))
	}
	page("https://www.example.com/", "http://www.github.com/acme/")
	page("https://www.example.net/", "https://github.com/acme-labs")

	for profile, want := range map[string]bool{
		"https://github.com/acme":      true,  // written another way on the page
		"https://github.com/acme-labs": false, // linked only from a host outside the scope
		"https://github.com/acme-dev":  false, // linked from nowhere
		"not a url":                    false,
	} {
		if got := support.ProfileLinkedFromScope(e, profile); got != want {
			t.Errorf("ProfileLinkedFromScope(%q) = %v, want %v", profile, got, want)
		}
	}

	for _, conf := range []int{support.TieDomainHandle, support.TieVerifiedDomain, support.TieLinkedByScope} {
		if !support.ProvedTie(conf) {
			t.Errorf("ProvedTie(%d) = false for a tie somebody else vouches for", conf)
		}
	}
	for _, conf := range []int{support.TieURL, support.TieEmail, support.TieHost, support.TiePhone,
		support.TieOrgName, 0} {
		if support.ProvedTie(conf) {
			t.Errorf("ProvedTie(%d) = true for what a profile says of itself", conf)
		}
	}
}
