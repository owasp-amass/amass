// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"strings"
)

// An observation is the record a signal's evidence is read from: one
// certificate key, one registration contact, one page, one set of MX
// records. Several signals can read the same record (a certificate's
// subject key identifier and the hash of its public key name one key), and
// together they say no more than the strongest of them does. A signal use
// names its observation in the catalog (observation) when other signals
// read the same record; the signals of one candidate with the same name
// count once. A signal that names none is its own observation.

// signalCountedTimes is how many findings of one signal, by different
// routes, add to a candidate's score.
const signalCountedTimes = 2

// observation is the name of the record the signal's evidence is read
// from: the catalog's name for it, or the signal's own ID.
func (s OwnershipSignal) observation() string {
	if s.Observation != "" {
		return s.Observation
	}
	return s.ID
}

// validObservations checks the observation names of a catalog's signals:
// each is a hyphenated name that is no signal's ID, at least two signals
// carry it (a name one signal carries is another's misspelled), and no
// negative signal does, since what counts against a candidate is never
// folded into what counts for it.
func validObservations(signals []OwnershipSignal) error {
	ids := map[string]bool{}
	carry := map[string]int{}
	for _, s := range signals {
		ids[s.ID] = true
		if s.Observation != "" {
			carry[s.Observation]++
		}
	}
	for _, s := range signals {
		o := s.Observation
		switch {
		case o == "":
		case !signalID.MatchString(o):
			return fmt.Errorf("signal %s: observation %q is not a hyphenated name", s.ID, o)
		case ids[o]:
			return fmt.Errorf("signal %s: observation %q is a signal's id", s.ID, o)
		case carry[o] < 2:
			return fmt.Errorf("signal %s: no other signal has the observation %q", s.ID, o)
		case s.Strength == StrengthNegative:
			return fmt.Errorf("signal %s: a negative signal is its own observation", s.ID)
		}
	}
	return nil
}

// valueKeyed are the observations whose signals can match different values
// of the one record, each saying something of its own: a registration
// contact whose street address and whose mail domain both match the
// organization's are two shared values, which rarely coincide, not one. For
// each, the function names the value a finding matched (from its route);
// findings of different values are different observations, and ones whose
// value it cannot tell stay one.
var valueKeyed = map[string]func(via string) string{
	"registration-contact": registrationValue,
}

// registrationValue names the contact detail a registration-contact finding
// matched, from a route such as "ContactRecord street_address StreetAddress"
// or "ContactRecord email domain ContactRecord". An identifier is taken for
// an email address, so an exact address and its mail domain stay one value.
func registrationValue(via string) string {
	f := strings.Fields(strings.SplitN(via, ",", 2)[0])
	if len(f) < 3 || f[0] != "ContactRecord" {
		return ""
	}
	switch label := f[1]; {
	case label == "email" || label == "id" || strings.HasPrefix(label, "email_"):
		return "email"
	case label == "location" || strings.Contains(label, "address"):
		return "address"
	default:
		return label
	}
}

// observationOf is the observation a finding of signal def reads: its
// catalog observation, narrowed to the value it matched where the
// observation is value keyed.
func observationOf(def OwnershipSignal, s GapSignal) string {
	o := def.observation()
	if value, ok := valueKeyed[o]; ok {
		if v := value(s.Via); v != "" {
			return o + ":" + v
		}
	}
	return o
}

// countedWeight is what one finding of a signal adds to a candidate's
// score: the catalog weight, or the finding's own when that is lower.
func countedWeight(def OwnershipSignal, s GapSignal) float64 {
	if s.Weight > 0 && s.Weight < def.Weight {
		return s.Weight
	}
	return def.Weight
}

// speakers returns, for a candidate's signals, the signal that speaks for
// each observation: the one with the most strong findings, then the one
// that adds the most to the score, then the one found first. The other
// signals of the observation repeat what it says. A signal that is its own
// observation speaks for itself; negative signals and those lookup does
// not know belong to none.
func speakers(signals []GapSignal, lookup func(string) (OwnershipSignal, bool)) map[string]string {
	type tally struct {
		found, strong int
		score         float64
	}
	// tallied by signal and observation, as one signal can read several
	// values of a value-keyed record
	tallies := map[string]*tally{}
	for _, s := range signals {
		def, ok := lookup(s.Signal)
		if !ok || def.Strength == StrengthNegative {
			continue
		}
		k := s.Signal + "\x00" + observationOf(def, s)
		t, ok := tallies[k]
		if !ok {
			t = &tally{}
			tallies[k] = t
		}
		t.found++
		if def.Strength == StrengthStrong && !s.Lowered() {
			t.strong++
		}
		if t.found <= signalCountedTimes {
			t.score += countedWeight(def, s)
		}
	}

	speaks := map[string]string{}
	for _, s := range signals {
		def, ok := lookup(s.Signal)
		if !ok {
			continue
		}
		o := observationOf(def, s)
		t, ok := tallies[s.Signal+"\x00"+o]
		if !ok {
			continue
		}
		cur, ok := speaks[o]
		if !ok {
			speaks[o] = s.Signal
			continue
		}
		if c := tallies[cur+"\x00"+o]; t.strong > c.strong || (t.strong == c.strong && t.score > c.score) {
			speaks[o] = s.Signal
		}
	}
	return speaks
}

// sharedObservation returns the other signals of all that read the record
// s reads.
func sharedObservation(s OwnershipSignal, all []OwnershipSignal) []OwnershipSignal {
	if s.Observation == "" {
		return nil
	}

	var out []OwnershipSignal
	for _, o := range all {
		if o.ID != s.ID && o.Observation == s.Observation {
			out = append(out, o)
		}
	}
	return out
}

// writeObservation documents the observation a signal shares with others,
// in a signal's section of the documentation.
func writeObservation(b *strings.Builder, s OwnershipSignal, all []OwnershipSignal) {
	others := sharedObservation(s, all)
	if len(others) == 0 {
		return
	}

	links := make([]string, 0, len(others))
	for _, o := range others {
		links = append(links, fmt.Sprintf("[%s](#%s)", o.Title, o.ID))
	}
	fmt.Fprintf(b, "\n**Observation:** `%s`, the record %s also reads. Of these, the strongest one found for a "+
		"candidate counts.\n", s.Observation, strings.Join(links, ", "))
}

// writeObservationText is the observation a signal shares with others, for
// a terminal.
func writeObservationText(b *strings.Builder, s OwnershipSignal, all []OwnershipSignal) {
	others := sharedObservation(s, all)
	if len(others) == 0 {
		return
	}

	ids := make([]string, 0, len(others))
	for _, o := range others {
		ids = append(ids, o.ID)
	}
	fmt.Fprintf(b, "  Observation: %s, also read by %s; the strongest one found counts\n", s.Observation,
		strings.Join(ids, ", "))
}
