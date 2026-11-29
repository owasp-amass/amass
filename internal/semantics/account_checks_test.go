// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import "testing"

func checkFor(t *testing.T, platform string) *AccountCheck {
	t.Helper()
	for _, p := range CheckedPlatforms() {
		if p.Platform == platform {
			return p.Check
		}
	}
	t.Fatalf("no check for %s", platform)
	return nil
}

func TestAccountChecksLoad(t *testing.T) {
	if n := len(CheckedPlatforms()); n < 10 {
		t.Errorf("checked platforms = %d", n)
	}
	plugins := map[string]bool{}
	for _, p := range CheckedPlatforms() {
		if plugins[p.Check.Plugin] {
			t.Errorf("plugin %s is named twice", p.Check.Plugin)
		}
		plugins[p.Check.Plugin] = true
	}
	if MaxRelevanceQuestions() <= 0 {
		t.Error("max_relevance_questions is not positive")
	}
	if MaxPersonSeeds() <= 0 {
		t.Error("max_person_seeds is not positive")
	}
	for _, p := range []string{"X", "LinkedIn", "Facebook", "Instagram", "YouTube"} {
		for _, c := range CheckedPlatforms() {
			if c.Platform == p {
				t.Errorf("%s cannot be asked without signing in, but has a check", p)
			}
		}
	}
}

func TestPlatformHandle(t *testing.T) {
	bsky := checkFor(t, "Bluesky")
	for seed, want := range map[string]string{"Example": "example.bsky.social", "ab": "", "support": "",
		"webmaster": "", "has space": ""} {
		if got := bsky.PlatformHandle(seed); got != want {
			t.Errorf("Bluesky PlatformHandle(%q) = %q, want %q", seed, got, want)
		}
	}
	if gh := checkFor(t, "GitHub"); gh.Asks(SeedOrganization) || !gh.Asks(SeedPerson) {
		t.Error("GitHub should be asked about people's handles only")
	}
	if kb := checkFor(t, "Keybase"); !kb.Asks(SeedOrganization) || !kb.Asks(SeedPerson) {
		t.Error("Keybase should be asked about every handle")
	}
}

func TestJudge(t *testing.T) {
	gh := checkFor(t, "GitHub")
	for _, tc := range []struct {
		status int
		body   string
		answer Answer
		kind   string
	}{
		{200, `{"login":"jsmith","type":"User"}`, Found, "code_host_user"},
		{200, `{"login":"example","type":"Organization"}`, Found, "code_host_organization"},
		{404, `{"message":"Not Found"}`, Missing, ""},
		{403, `{"message":"rate limit"}`, Unknown, ""},
		{200, `not json`, Unknown, ""},
	} {
		if a, k := gh.Judge(tc.status, tc.body); a != tc.answer || k != tc.kind {
			t.Errorf("GitHub Judge(%d, %s) = %v, %q", tc.status, tc.body, a, k)
		}
	}

	kb := checkFor(t, "Keybase")
	if a, _ := kb.Judge(200, `{"them":[null]}`); a != Missing {
		t.Errorf("Keybase missing user = %v", a)
	}
	if a, k := kb.Judge(200, `{"them":[{"basics":{"username":"jsmith"}}]}`); a != Found || k != PlatformProfileKind {
		t.Errorf("Keybase user = %v, %q", a, k)
	}
	tg := checkFor(t, "Telegram")
	if a, _ := tg.Judge(200, `<div class="tgme_page_title">Jane</div>`); a != Found {
		t.Errorf("Telegram profile = %v", a)
	}
	if a, _ := tg.Judge(200, `<div>If you have Telegram</div>`); a != Missing {
		t.Errorf("Telegram missing = %v", a)
	}
}

func TestJSONText(t *testing.T) {
	var v any = map[string]any{"a": []any{map[string]any{"b": "x"}, nil}, "n": 3.0}
	for path, want := range map[string]string{"a.0.b": "x", "a.1.b": "", "a.2": "", "n": "3", "missing": ""} {
		if got := jsonText(v, path); got != want {
			t.Errorf("jsonText(%q) = %q, want %q", path, got, want)
		}
	}
}
