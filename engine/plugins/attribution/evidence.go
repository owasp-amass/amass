// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attribution

import (
	"slices"

	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
	"github.com/owasp-amass/amass/v5/internal/voices"
)

// ownershipEvidence is the evidence an automatic ownership carries to the
// scope for the assets it brought under the organization. The ownership
// was written on a count of its signals, whoever spoke; what enters scope
// is weighed by who is speaking, as a related domain is: each signal goes
// at its catalog strength with its speaker, so that an authority's word or
// both sides' admits, two parties' together do, and one party's alone is
// left for review (the scope's admission rule). A strong signal that rests
// on what assistants contributed, or that only a reviewer may count (a
// document, a declaration), is supporting, and a signal the catalog does
// not know is supporting and names nobody.
//
// An ownership a trained model decided adds the model's decision, which
// names nobody and admits by itself, unless the signals are one party's
// word alone: such evidence waits for a second party whatever a model
// makes of it, as it does for a related domain.
func ownershipEvidence(a review.AppliedOwnership) []et.AdmissionEvidence {
	ev := make([]et.AdmissionEvidence, 0, len(a.Proposal.SignalIDs)+1)
	for _, id := range a.Proposal.SignalIDs {
		e := et.AdmissionEvidence{Signal: id, Strength: et.StrengthSupporting}
		if s, ok := lens.LookupOwnershipSignal(id); ok {
			e.AssertedBy = s.AssertedBy
			switch {
			case s.Strength == lens.StrengthNegative:
				e.Strength = et.StrengthNegative
			case s.Strength == lens.StrengthStrong && !lens.ReviewOnlyKind(s.Kind) &&
				!slices.Contains(a.Contributed, id):
				e.Strength = et.StrengthStrong
			}
		}
		ev = append(ev, e)
	}

	if a.Proposal.ModelID != "" && !onePartysWord(ev) {
		ev = append(ev, et.AdmissionEvidence{Signal: et.SignalOwnershipAttribution, Strength: et.StrengthStrong,
			Detail: "decided by " + a.Proposal.ModelID})
	}
	return ev
}

// onePartysWord reports whether the evidence is one party's word alone
// (voices.OneParty): the candidate's, the organization's or a public
// source's, or nobody's. Evidence that counts against the asset is no
// one's word for it.
func onePartysWord(ev []et.AdmissionEvidence) bool {
	vs := make([]voices.Voice, 0, len(ev))
	for _, e := range ev {
		if e.Strength != et.StrengthNegative {
			vs = append(vs, voices.Voice{Signal: e.Signal, By: e.AssertedBy, Strong: e.Strength == et.StrengthStrong})
		}
	}
	return voices.OneParty(vs)
}
