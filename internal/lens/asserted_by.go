// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"strings"
)

// Who is speaking when a signal's evidence is found (asserted_by in the
// signal catalogs). An asset can say anything about itself, so evidence is
// worth more when the other side, or a party that checks, says it too. The
// value is recorded with each signal and shown with it; it does not change
// what a signal decides.
const (
	// AssertedByCandidate is the asset being judged, in its own records:
	// its DNS, its pages, its registration.
	AssertedByCandidate = "candidate"
	// AssertedBySubject is the organization, in its own records and assets.
	AssertedBySubject = "subject"
	// AssertedByAuthority is a third party that checks before it records,
	// such as a certificate authority or an address registry.
	AssertedByAuthority = "authority"
	// AssertedByPublic is a third party that anyone can write to.
	AssertedByPublic = "public"
	// AssertedByMutual is both sides, each confirming the other.
	AssertedByMutual = "mutual"
)

// assertedByValues are the values of asserted_by, in the order the
// documentation lists them, each with who is speaking.
var assertedByValues = [][2]string{
	{AssertedByCandidate, "The asset being judged, in its own records: its DNS, its pages, its registration."},
	{AssertedBySubject, "The organization, in its own records and assets."},
	{AssertedByAuthority, "A third party that checks before it records, such as a certificate authority or an " +
		"address registry."},
	{AssertedByPublic, "A third party that anyone can write to, such as a public knowledge base."},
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

// OneSidedEvidence reports whether the related-domain signals ids rest on
// one party's word alone: each is asserted by the candidate, or each by the
// subject. Either can say anything about itself, so such evidence waits for
// the other side, or for a third party, before a model's admission counts.
// Signals the catalog does not know are passed over; with no known signal
// nobody vouches, which is one-sided too.
func OneSidedEvidence(ids []string) bool {
	return assertedOnlyBy(ids, AssertedByCandidate) || assertedOnlyBy(ids, AssertedBySubject)
}

// assertedOnlyBy reports whether every related-domain signal among ids that
// the catalog knows is asserted by by. With no known signal nobody else
// vouches, so it is.
func assertedOnlyBy(ids []string, by string) bool {
	for _, id := range ids {
		if s, ok := LookupHorizontalSignal(id); ok && s.AssertedBy != by {
			return false
		}
	}
	return true
}

// writeAssertedBySection documents the values of asserted_by, after a
// catalog's table of its signals.
func writeAssertedBySection(b *strings.Builder) {
	b.WriteString("\n## Who asserts the evidence\n\n")
	b.WriteString("Each signal records who is speaking when its evidence is found. An asset can say anything about " +
		"itself, so the same evidence is worth more when the other side, or a party that checks, says it too. " +
		"The value is shown with each signal below. It does not change what a signal decides.\n\n")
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
