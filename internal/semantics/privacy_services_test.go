// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import (
	"slices"
	"testing"
)

// The catalog loads (the loader panics on an empty list, or a repeated or
// unnormalized value) and holds what the registrant package needs.
func TestPrivacyServicesCatalog(t *testing.T) {
	p := PrivacyServicesCatalog()
	if p.About == "" || p.License == "" {
		t.Error("the catalog says what it is and carries the license")
	}
	for _, want := range []string{"domains by proxy", "whoisguard", "perfect privacy"} {
		if !slices.Contains(p.Services, want) {
			t.Errorf("services lacks %q", want)
		}
	}
	if !slices.Contains(p.Redactions, "redacted") {
		t.Error("redactions lacks the plain word")
	}
	// a stem in both lists must not pair with itself: the pair rule needs
	// two words
	if !slices.Contains(p.Pair.First, "proxy") || !slices.Contains(p.Pair.Second, "proxy") {
		t.Error("proxy is a stem of both sides of the pair rule")
	}
}
