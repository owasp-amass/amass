// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

func TestFindAccounts(t *testing.T) {
	g := graphtest.VendorFixture()
	n := 0
	add := func(raw string) string {
		n++
		id := "u-acct-" + string(rune('a'+n))
		g.Assets[id] = graph.Asset{ID: id, Type: "URL", Key: raw, Content: map[string]any{"url": raw}}
		return id
	}
	link := func(from, label, to string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: "SimpleRelation"})
	}

	for _, raw := range []string{
		"https://github.com/owasp",
		"https://twitter.com/owaspuniv",
		"https://www.linkedin.com/company/owasp-university",
		"https://github.com/features", // a reserved site page, not an account
		"https://www.owasp.org/",      // not a known platform
	} {
		link("owasp", "social_media_profile", add(raw))
	}

	r, err := FindAccounts(context.Background(), g, graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}

	got := map[string]AccountEntry{}
	for _, a := range r.Accounts {
		got[a.Platform] = a
	}
	if len(r.Accounts) != 3 {
		t.Fatalf("accounts = %+v", r.Accounts)
	}
	if gh := got["GitHub"]; gh.Handle != "owasp" || gh.Type != "code" {
		t.Errorf("github = %+v", gh)
	}
	if x := got["X"]; x.Handle != "owaspuniv" {
		t.Errorf("x = %+v", x)
	}
	if li := got["LinkedIn"]; li.Handle != "owasp-university" {
		t.Errorf("linkedin = %+v", li)
	}
	// The reserved GitHub page and the plain website are not accounts.
	for _, a := range r.Accounts {
		if a.Handle == "features" || strings.Contains(a.URL, "owasp.org") {
			t.Errorf("non-account matched: %+v", a)
		}
	}

	text := r.Text()
	for _, want := range []string{"GitHub: owasp", "LinkedIn: owasp-university"} {
		if !strings.Contains(text, want) {
			t.Errorf("report lacks %q:\n%s", want, text)
		}
	}
}

func TestMatchAccount(t *testing.T) {
	cases := []struct {
		raw, platform, handle string
		ok                    bool
	}{
		{"https://github.com/owasp-amass", "GitHub", "owasp-amass", true},
		{"http://www.twitter.com/jeff", "X", "jeff", true},
		{"https://x.com/jeff", "X", "jeff", true},
		{"https://www.linkedin.com/in/jeff-foley", "LinkedIn", "jeff-foley", true},
		{"https://youtube.com/@owasp", "YouTube", "owasp", true},
		{"https://github.com/login", "", "", false},
		{"https://example.com/owasp", "", "", false},
	}
	for _, c := range cases {
		platform, entry, ok := matchAccount(c.raw)
		if ok != c.ok || platform != c.platform || (ok && entry.Handle != c.handle) {
			t.Errorf("matchAccount(%q) = (%q,%q,%v), want (%q,%q,%v)", c.raw, platform, entry.Handle, ok,
				c.platform, c.handle, c.ok)
		}
	}
}

// Stored platform accounts are listed with what tied them: verified profiles
// and the profiles they link with the organization's accounts, leads apart
// and out of the platform counts, and a stored account a profile URL also
// names only once.
func TestFindAccountsStored(t *testing.T) {
	g := graphtest.VendorFixture()
	if g.EvidenceByID == nil {
		g.EvidenceByID = map[string][]graph.Evidence{}
	}
	account := func(id, uid, kind, user string, props map[string]string) {
		g.Assets[id] = graph.Asset{ID: id, Type: "Account", Key: uid,
			Content: map[string]any{"unique_id": uid, "account_type": kind, "username": user}}
		for name, value := range props {
			g.EvidenceByID[id] = append(g.EvidenceByID[id], graph.Evidence{ID: id + name, SubjectID: id,
				Kind: "property", Property: map[string]any{"property_name": name, "property_value": value}})
		}
	}
	link := func(from, label, to string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: "SimpleRelation"})
	}
	page := "https://keybase.io/owasp"
	g.Assets["u-kb"] = graph.Asset{ID: "u-kb", Type: "URL", Key: page, Content: map[string]any{"url": page}}
	gh := "https://github.com/owasp"
	g.Assets["u-gh"] = graph.Asset{ID: "u-gh", Type: "URL", Key: gh, Content: map[string]any{"url": gh}}

	account("a-kb", "keybase:owasp", "platform_profile", "owasp",
		map[string]string{"verified": "true", "verified_by": "owasp.org", "seed_kind": "organization"})
	link("a-kb", "profile_page", "u-kb")
	link("a-kb", "shares_username", "owasp.org")
	account("a-md", "mastodon.social:owasp", "platform_profile", "owasp",
		map[string]string{"verified": "false", "seed_kind": "organization", "tied_by": "owasp.org"})
	link("a-md", "shares_username", "owasp.org")
	account("a-x", "x:owaspfdn", "platform_profile", "owaspfdn",
		map[string]string{"verified": "true", "verified_by": "Keybase profile owasp"})
	link("a-x", "shares_username", "a-kb")
	account("a-gh", "github:owasp", "code_host_organization", "owasp", nil)
	link("owasp", "account", "a-gh")
	link("owasp", "social_media_profile", "u-gh")

	r, err := FindAccounts(context.Background(), g, graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}

	got := map[string]AccountEntry{}
	for _, a := range r.Accounts {
		got[a.Platform+":"+a.Handle] = a
	}
	if len(r.Accounts) != 4 {
		t.Fatalf("accounts = %+v", r.Accounts)
	}
	if kb := got["Keybase:owasp"]; kb.Status != AccountVerified || kb.VerifiedBy != "owasp.org" || kb.URL != page ||
		kb.AccountID != "a-kb" {
		t.Errorf("keybase = %+v", kb)
	}
	// what a lead says of itself is shown, and verifies nothing
	if md := got["Mastodon:owasp"]; md.Status != AccountLead || md.TiedBy != "owasp.org" || md.VerifiedBy != "" ||
		!strings.Contains(accountNote(md), "names owasp.org in its own profile") {
		t.Errorf("mastodon = %+v", md)
	}
	if x := got["X:owaspfdn"]; x.Status != AccountVerified {
		t.Errorf("linked x = %+v", x)
	}
	if g := got["GitHub:owasp"]; g.AccountID != "a-gh" || g.Status != AccountVerified {
		t.Errorf("github = %+v", g)
	}
	for _, p := range r.ByPlatform {
		if p.Key == "Mastodon" {
			t.Errorf("a lead counts toward the platforms: %+v", r.ByPlatform)
		}
	}

	text := r.Text()
	lead := strings.Index(text, "Leads:")
	if lead < 0 || strings.Index(text, "Mastodon: owasp") < lead || strings.Index(text, "Keybase: owasp") > lead {
		t.Errorf("leads are not apart:\n%s", text)
	}
}
