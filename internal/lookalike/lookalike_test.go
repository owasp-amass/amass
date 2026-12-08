// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lookalike

import (
	"slices"
	"testing"
)

func TestCandidates(t *testing.T) {
	r, err := LoadRules()
	if err != nil {
		t.Fatal(err)
	}

	c := r.Candidates("example.edu")
	for _, want := range []string{
		"exmple.edu",   // deletion
		"exapmle.edu",  // transposition
		"exsmple.edu",  // a for its neighbor s
		"exaample.edu", // a typed twice
		"exampkle.edu", // k typed next to l
		"example.com",  // another suffix
	} {
		if !slices.Contains(c, want) {
			t.Errorf("candidates lack %s", want)
		}
	}
	for _, unwanted := range []string{"example.edu", "exzzple.edu", "-xample.edu"} {
		if slices.Contains(c, unwanted) {
			t.Errorf("candidates include %s", unwanted)
		}
	}
	if len(c) > r.MaxCandidates || !slices.IsSorted(c) {
		t.Errorf("%d candidates, sorted %v", len(c), slices.IsSorted(c))
	}

	if c := r.Candidates("zzq.edu"); len(c) != 0 {
		t.Errorf("a short label has candidates: %v", c)
	}
	if c := r.Candidates("www.example.edu"); len(c) != 0 {
		t.Errorf("a name below a registered domain has candidates: %v", c)
	}
	if c := r.Candidates("example.co.uk"); !slices.Contains(c, "exmple.co.uk") || !slices.Contains(c, "example.com") {
		t.Errorf("a two-label suffix: %v", c)
	}
}

// Typos are the typing mistakes alone, every one of them: no other suffix,
// and no limit on their number.
func TestTypos(t *testing.T) {
	r, err := LoadRules()
	if err != nil {
		t.Fatal(err)
	}

	typos := r.Typos("example.edu")
	if !slices.Contains(typos, "exmple.edu") || slices.Contains(typos, "example.com") ||
		slices.Contains(typos, "example.edu") || !slices.IsSorted(typos) {
		t.Errorf("typos of example.edu: %v", typos)
	}
	for _, c := range r.Candidates("example.edu") {
		if _, suffix, _ := Split(c); suffix == "edu" && !slices.Contains(typos, c) {
			t.Errorf("the candidate %s is not among the typos", c)
		}
	}
	if got := r.Typos("zzq.edu"); len(got) != 0 {
		t.Errorf("a short label has typos: %v", got)
	}
}

// The imitations the impersonation guard reads: typos, look-alike
// spellings and lure words, under the domain's suffix only.
func TestImitations(t *testing.T) {
	r, err := LoadRules()
	if err != nil {
		t.Fatal(err)
	}
	im := r.Imitations("examplemail.com")
	for name, want := range map[string]Imitation{
		"examplemaill.com":      {Kind: ImitationTypo},
		"examplernail.com":      {Kind: ImitationHomoglyph, Detail: "rn for m"},
		"examplemail-login.com": {Kind: ImitationCombo, Detail: "login"},
		"secureexamplemail.com": {Kind: ImitationCombo, Detail: "secure"},
	} {
		if got, ok := im[name]; !ok || got != want {
			t.Errorf("%s: %+v, %v; want %+v", name, got, ok, want)
		}
	}
	for _, not := range []string{"examplemail.com", "examplemail.org", "examplemail-login.net"} {
		if _, ok := im[not]; ok {
			t.Errorf("%s is listed as an imitation of examplemail.com", not)
		}
	}
}
