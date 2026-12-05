// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attribution

import (
	"testing"

	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// What an automatic ownership brings is proposed to the scope on the
// ownership's signals, each at its catalog strength with who is speaking,
// so the scope's admission rule weighs them. Strong signals that rest on
// contributions, or that only a reviewer may count, go as supporting, and
// an unknown signal names nobody.
func TestOwnershipEvidenceNamesWhoSpeaks(t *testing.T) {
	a := review.AppliedOwnership{
		Proposal: review.OwnershipProposal{SignalIDs: []string{"shared-registrant-details", "certificate-key-reuse",
			"bug-bounty-scope", "spf-authorizes", "no-such-signal"}},
		Contributed: []string{"spf-authorizes"},
	}
	want := map[string]struct{ strength, by string }{
		"shared-registrant-details": {et.StrengthStrong, lens.AssertedByCandidate},
		"certificate-key-reuse":     {et.StrengthStrong, lens.AssertedByAuthority},
		// a declaration is for a reviewer to count
		"bug-bounty-scope": {et.StrengthSupporting, lens.AssertedBySubject},
		// strong in the catalog, and here it rests on a contribution
		"spf-authorizes": {et.StrengthSupporting, lens.AssertedByCandidate},
		"no-such-signal": {et.StrengthSupporting, ""},
	}

	ev := ownershipEvidence(a)
	if len(ev) != len(want) {
		t.Fatalf("%d pieces of evidence, want %d: %+v", len(ev), len(want), ev)
	}
	for _, e := range ev {
		w, ok := want[e.Signal]
		if !ok || e.Strength != w.strength || e.AssertedBy != w.by {
			t.Errorf("%s goes as %s from %q, want %s from %q", e.Signal, e.Strength, e.AssertedBy, w.strength, w.by)
		}
	}
}

// An ownership a trained model decided adds the model's decision, which
// names nobody and admits by itself, to the signals, unless they are one
// party's word alone: then only the signals go, and the scope leaves the
// asset for review.
func TestOwnershipEvidenceOfAModel(t *testing.T) {
	decision := func(ids ...string) (int, bool) {
		ev := ownershipEvidence(review.AppliedOwnership{Proposal: review.OwnershipProposal{
			ModelID: "ownership-v1", SignalIDs: ids}})
		for _, e := range ev {
			if e.Signal == et.SignalOwnershipAttribution {
				return len(ev), e.Strength == et.StrengthStrong && e.AssertedBy == ""
			}
		}
		return len(ev), false
	}

	// the candidate's word twice is one party's word
	if n, decided := decision("shared-registrant-details", "spf-authorizes"); n != 2 || decided {
		t.Errorf("a model's ownership on the candidate's word alone carries %d pieces, a decision %v; want 2 and none",
			n, decided)
	}
	// an authority's word beside it is not
	if n, decided := decision("shared-registrant-details", "certificate-key-reuse"); n != 3 || !decided {
		t.Errorf("a model's ownership an authority vouches for carries %d pieces, a decision %v; want 3 and one",
			n, decided)
	}
	// with no signal nobody vouches
	if n, decided := decision(); n != 0 || decided {
		t.Errorf("a model's ownership with no signal carries %d pieces, a decision %v; want none", n, decided)
	}
}
