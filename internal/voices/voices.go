// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package voices holds the rule that says when the evidence tying a domain
// to an organization is enough to add the domain without a person. An asset
// can say anything about itself, so the rule counts who is speaking, not how
// much is said: a party that checks before it records, or both sides
// confirming each other, is enough alone; any other strong evidence needs a
// second party to say something too; and one party's word, however much of
// it, waits for review. A public source is no second party to the
// candidate: anyone can write to it, so whoever writes the candidate's
// records can write it too. It has one home so the lens that reports candidates
// and the session scope that admits them decide alike, and it imports
// nothing, so neither pulls the other in.
package voices

import "fmt"

// Who is speaking when evidence is found (asserted_by in the signal
// catalogs).
const (
	// Candidate is the asset being judged, in its own records: its DNS, its
	// pages, its registration.
	Candidate = "candidate"
	// Subject is the organization, in its own records and assets.
	Subject = "subject"
	// Authority is a third party that checks before it records, such as a
	// certificate authority or an address registry.
	Authority = "authority"
	// Public is a third party that anyone can write to: a public knowledge
	// base, a profile on a platform. It seconds the organization's word,
	// and never the candidate's (seconds).
	Public = "public"
	// Mutual is both sides, each confirming the other.
	Mutual = "mutual"
)

// How a verdict was reached.
const (
	// Alone: one strong voice is enough, an authority's or both sides'.
	Alone = "alone"
	// Together: a strong voice and a second party's.
	Together = "together"
	// Review: the evidence waits for a person.
	Review = "review"
)

// Voice is one piece of evidence: the signal that found it, who asserts
// it, and whether the signal is strong.
type Voice struct {
	Signal string
	By     string
	Strong bool
}

// Verdict is what the rule makes of a candidate's voices.
type Verdict struct {
	// Admits reports that the evidence is enough without a person.
	Admits bool
	// How is Alone, Together or Review.
	How string
	// Reason says why, for a report, a log line or a decision's rationale.
	Reason string
}

// Decide applies the rule to a candidate's voices. negative reports that a
// signal counts against the candidate, which always leaves it for review.
// A voice that names no party is passed over.
func Decide(vs []Voice, negative bool) Verdict {
	if negative {
		return Verdict{How: Review, Reason: "a signal counts against it"}
	}

	var strong []Voice
	for _, v := range vs {
		if v.By == "" || !v.Strong {
			continue
		}
		if v.By == Authority || v.By == Mutual {
			return Verdict{Admits: true, How: Alone, Reason: v.Signal + " is asserted by " + speaker(v.By)}
		}
		strong = append(strong, v)
	}
	if len(strong) == 0 {
		return Verdict{How: Review, Reason: "no strong signal"}
	}

	for _, s := range strong {
		for _, v := range vs {
			if seconds(v.By, s.By) {
				return Verdict{Admits: true, How: Together, Reason: fmt.Sprintf("%s (%s) with %s (%s)",
					s.Signal, speaker(s.By), v.Signal, speaker(v.By))}
			}
		}
	}
	// no voice seconds a strong one
	for _, v := range vs {
		if v.By != "" && v.By != strong[0].By {
			return Verdict{How: Review, Reason: oneHandReason}
		}
	}
	return Verdict{How: Review, Reason: "only " + speaker(strong[0].By) + " says so"}
}

// oneHandReason is why the candidate's word with a public source's waits.
const oneHandReason = "only the candidate and a public source, which anyone can write to, say so"

// seconds reports whether a voice asserted by a is a second party to one
// asserted by b: it names a party, another one, and the two are not the
// candidate and a public source. Whoever writes the candidate's records
// can write to a public source as well, so the pair is one hand.
func seconds(a, b string) bool {
	if a == "" || b == "" || a == b {
		return false
	}
	oneHand := (a == Candidate && b == Public) || (a == Public && b == Candidate)
	return !oneHand
}

// OneParty reports whether the voices are one party's word alone: the
// candidate's, the organization's or a public source's, or the candidate's
// with a public source's (seconds). With no voice nobody vouches, which is
// one party's word too. Such evidence waits for a second party, or for a
// person, whatever a model makes of it.
func OneParty(vs []Voice) bool {
	for i, a := range vs {
		if a.By == Authority || a.By == Mutual {
			return false
		}
		for _, b := range vs[i+1:] {
			if seconds(a.By, b.By) {
				return false
			}
		}
	}
	return true
}

// speaker names a party in a sentence.
func speaker(by string) string {
	switch by {
	case Candidate:
		return "the candidate"
	case Subject:
		return "the organization"
	case Authority:
		return "an authority"
	case Public:
		return "a public source"
	case Mutual:
		return "both sides"
	}
	return by
}
