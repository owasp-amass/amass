// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"math"
	"slices"
)

// One scorer rates the signals found for a candidate, whatever question
// they answer (their use). The use picks the catalog the signals are looked
// up in and the rule that combines them:
//
//   - corroboration (owned-asset, duplicate): weights add, each signal at
//     most twice, and the strong and corroborating signals decide whether
//     the candidate is proposed, needs review or is weak
//     (corroborationScore);
//   - noisy-OR (related-domain, infrastructure): independent signals
//     corroborate without the confidence ever reaching past 100, and the set
//     is strong when it holds a strong signal (noisyORScore).
//
// Under either rule signals that read one record (one observation) are one
// voice, a strong signal that rests on contributions or on stale evidence
// counts as supporting, and a negative signal counts against.

// Uses besides those of the signal catalog (UseOwnedAsset,
// UseRelatedDomain): the infrastructure catalog and the duplicate
// organization catalog.
const (
	UseInfrastructure = "infrastructure"
	UseDuplicate      = "duplicate"
)

// scoreRule is how a use combines its signals.
type scoreRule int

const (
	ruleCorroboration scoreRule = iota
	ruleNoisyOR
)

// scoring is a use's catalog and rule.
type scoring struct {
	rule   scoreRule
	lookup func(string) (OwnershipSignal, bool)
}

// scorings are the uses a score can be asked for.
var scorings = map[string]scoring{
	UseOwnedAsset:     {rule: ruleCorroboration, lookup: LookupOwnershipSignal},
	UseDuplicate:      {rule: ruleCorroboration, lookup: DuplicateSignal},
	UseRelatedDomain:  {rule: ruleNoisyOR, lookup: LookupHorizontalSignal},
	UseInfrastructure: {rule: ruleNoisyOR, lookup: LookupInfrastructureSignal},
}

// SignalScore is a candidate's signals rated for one use. The
// corroboration rule sets Score (0 to 1) and Decision (GapPropose,
// GapReview or GapWeak); noisy-OR sets Confidence (0 to 100) and Strong.
type SignalScore struct {
	Score      float64
	Decision   string
	Confidence int
	Strong     bool
}

// ScoreSignals rates signals for use. attachable, which only the
// corroboration rule reads, says whether an OAM relationship can record the
// outcome: without one a candidate is never proposed. An unknown use rates
// nothing.
func ScoreSignals(use string, signals []GapSignal, attachable bool) SignalScore {
	s, ok := scorings[use]
	if !ok {
		return SignalScore{}
	}
	if s.rule == ruleNoisyOR {
		confidence, strong := noisyORScore(signals, s.lookup)
		return SignalScore{Confidence: confidence, Strong: strong}
	}
	score, decision := corroborationScore(signals, attachable, s.lookup)
	return SignalScore{Score: score, Decision: decision}
}

// idSignals are the found signals with the catalog IDs in ids, one that
// counts as supporting for each ID in lowered.
func idSignals(ids, lowered []string) []GapSignal {
	out := make([]GapSignal, 0, len(ids))
	for _, id := range ids {
		out = append(out, GapSignal{Signal: id, Contributed: slices.Contains(lowered, id)})
	}
	return out
}

// noisyORScore combines the weights of the distinct, known signals with a
// noisy-OR and reports whether any is strong. Signals that read the same
// record (one observation) are one voice in it, at the largest of their
// weights. A strong signal that is lowered counts as supporting; a negative
// signal lowers the confidence by its weight, and with one the set is
// never strong.
func noisyORScore(signals []GapSignal, lookup func(string) (OwnershipSignal, bool)) (confidence int, strong bool) {
	seen := map[string]bool{}
	// the largest weight of each observation, in the order they were found
	best := map[string]float64{}
	var observed []string
	kept, negative := 1.0, false
	for _, f := range signals {
		if seen[f.Signal] {
			continue
		}
		s, ok := lookup(f.Signal)
		if !ok {
			continue
		}
		seen[f.Signal] = true
		if s.Strength == StrengthNegative {
			negative = true
			kept *= 1 - s.Weight
			continue
		}
		if s.Strength == StrengthStrong && !f.Lowered() {
			strong = true
		}
		o := observationOf(s, f)
		if _, ok := best[o]; !ok {
			observed = append(observed, o)
		}
		best[o] = max(best[o], s.Weight)
	}
	if len(seen) == 0 {
		return 0, false
	}
	missed := 1.0
	for _, o := range observed {
		missed *= 1 - best[o]
	}

	return int(math.Round((1 - missed) * kept * 100)), strong && !negative
}
