// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"slices"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/voices"
)

// Who is speaking when a signal's evidence is found (asserted_by in the
// signal catalogs). An asset can say anything about itself, so evidence is
// worth more when the other side, or a party that checks, says it too. The
// value is recorded with each signal and shown with it. For a related
// domain it decides whether the evidence is enough without a person
// (HorizontalAdmission, the rule of the voices package). For an ownership
// it does not change what is proposed or recorded, and decides whether
// what an automatic ownership brings enters scope (the attribution
// plugin's ownershipEvidence, weighed by the scope). For the
// infrastructure catalog it does not change what a signal decides.
const (
	// AssertedByCandidate is the asset being judged, in its own records:
	// its DNS, its pages, its registration.
	AssertedByCandidate = voices.Candidate
	// AssertedBySubject is the organization, in its own records and assets.
	AssertedBySubject = voices.Subject
	// AssertedByAuthority is a third party that checks before it records,
	// such as a certificate authority or an address registry.
	AssertedByAuthority = voices.Authority
	// AssertedByPublic is a third party that anyone can write to.
	AssertedByPublic = voices.Public
	// AssertedByMutual is both sides, each confirming the other.
	AssertedByMutual = voices.Mutual
)

// assertedByValues are the values of asserted_by, in the order the
// documentation lists them, each with who is speaking.
var assertedByValues = [][2]string{
	{AssertedByCandidate, "The asset being judged, in its own records: its DNS, its pages, its registration."},
	{AssertedBySubject, "The organization, in its own records and assets."},
	{AssertedByAuthority, "A third party that checks before it records, such as a certificate authority or an " +
		"address registry."},
	{AssertedByPublic, "A third party that anyone can write to, such as a public knowledge base or a profile on " +
		"a platform. It seconds the organization's word, never the candidate's."},
	{AssertedByMutual, "Both sides, each confirming the other."},
}

// validAssertedBy checks that a signal says who asserts its evidence, with
// the reason.
func validAssertedBy(s OwnershipSignal) error {
	for _, v := range assertedByValues {
		if s.AssertedBy == v[0] {
			if strings.TrimSpace(s.AssertedReason) == "" {
				return fmt.Errorf("signal %s: asserted_reason is required", s.ID)
			}
			return nil
		}
	}
	return fmt.Errorf("signal %s: asserted_by must be candidate, subject, authority, public or mutual", s.ID)
}

// HorizontalVoices are the related-domain signals ids as the voices the
// admission rule counts: who asserts each, and whether it is strong. A
// strong signal in contributed, which rests on what assistants contributed,
// is a voice but not a strong one. The second result reports a negative
// signal among ids, which is not a voice. Signals the catalog does not know
// are passed over.
func HorizontalVoices(ids, contributed []string) ([]voices.Voice, bool) {
	return signalVoices(ids, contributed, LookupHorizontalSignal)
}

// signalVoices is HorizontalVoices for the signals lookup defines.
func signalVoices(ids, contributed []string, lookup func(string) (OwnershipSignal, bool)) ([]voices.Voice, bool) {
	var vs []voices.Voice
	var negative bool
	seen := map[string]bool{}
	for _, id := range ids {
		s, ok := lookup(id)
		if !ok || seen[id] {
			continue
		}
		seen[id] = true
		if s.Strength == StrengthNegative {
			negative = true
			continue
		}
		vs = append(vs, voices.Voice{Signal: id, By: s.AssertedBy,
			Strong: s.Strength == StrengthStrong && !slices.Contains(contributed, id)})
	}
	return vs, negative
}

// HorizontalAdmission applies the admission rule to a candidate's
// related-domain signals: whether they are enough to add the domain without
// a person, how (voices.Alone, voices.Together or voices.Review), and why.
// A strong signal asserted by an authority or by both sides is enough
// alone; any other strong signal needs a signal from a second party, which
// a public source is not to the candidate;
// one party's word, and a candidate with a negative signal, wait for
// review.
func HorizontalAdmission(ids, contributed []string) voices.Verdict {
	return voices.Decide(HorizontalVoices(ids, contributed))
}

// OneSidedEvidence reports whether the related-domain signals ids rest on
// one party's word alone: each is asserted by the candidate, or each by the
// subject, or each by a public source, or by the candidate and a public
// source between them. Any of them can say anything, so
// such evidence waits for a second party before a model's admission
// counts. Signals the catalog does not know are passed over; with no known
// signal nobody vouches, which is one-sided too.
func OneSidedEvidence(ids []string) bool {
	vs, _ := HorizontalVoices(ids, nil)
	return voices.OneParty(vs)
}

// OneSidedOwnership is OneSidedEvidence for the owned-asset signals ids:
// whether the evidence that an organization holds a single asset is one
// party's word alone. A count of such signals writes no relationship
// without a person (review.AttributeOwnership): the values the candidate
// publishes to match the organization's, such as a verification token or a
// mail signing key, are public, and anyone can copy them.
func OneSidedOwnership(ids []string) bool {
	vs, _ := signalVoices(ids, nil, LookupOwnershipSignal)
	return voices.OneParty(vs)
}

// assertedOnlyBy reports whether every related-domain signal among ids that
// the catalog knows is asserted by one of by. With no known signal nobody
// else vouches, so it is.
func assertedOnlyBy(ids []string, by ...string) bool {
	for _, id := range ids {
		if s, ok := LookupHorizontalSignal(id); ok && !slices.Contains(by, s.AssertedBy) {
			return false
		}
	}
	return true
}

// assertedByDecidesNothing closes the asserted_by section of a catalog
// whose decisions do not read the value.
const assertedByDecidesNothing = "It does not change what a signal decides."

// assertedByDecidesScope closes the asserted_by section of the ownership
// catalog: the value is not read when an ownership is scored, and is when
// what the ownership brings is proposed for scope.
const assertedByDecidesScope = "It does not change whether an ownership is proposed or recorded. It decides " +
	"whether what an automatic ownership brings under the organization enters scope without a person: an " +
	"authority's word or both sides' does, two parties' together do, and one party's alone is left for review."

// writeAssertedBySection documents the values of asserted_by, after a
// catalog's table of its signals. decides says what the value changes for
// the catalog's decisions.
func writeAssertedBySection(b *strings.Builder, decides string) {
	b.WriteString("\n## Who asserts the evidence\n\n")
	b.WriteString("Each signal records who is speaking when its evidence is found. An asset can say anything about " +
		"itself, so the same evidence is worth more when the other side, or a party that checks, says it too. " +
		"The value is shown with each signal below. " + decides + "\n\n")
	b.WriteString("| Asserted by | Who is speaking |\n| --- | --- |\n")
	for _, v := range assertedByValues {
		fmt.Fprintf(b, "| `%s` | %s |\n", v[0], v[1])
	}
}

// writeAssertedBy documents who asserts a signal's evidence, in a signal's
// section of the documentation.
func writeAssertedBy(b *strings.Builder, s OwnershipSignal) {
	fmt.Fprintf(b, "\n**Asserted by:** `%s`. %s\n", s.AssertedBy, s.AssertedReason)
}

// writeAssertedByText is who asserts a signal's evidence, for a terminal.
func writeAssertedByText(b *strings.Builder, s OwnershipSignal) {
	fmt.Fprintf(b, "  Asserted by: %s. %s\n", s.AssertedBy, s.AssertedReason)
}
