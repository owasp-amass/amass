// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"math"
	"slices"
	"testing"
)

// The one scorer gives every use the scores its own scorer gave before
// they were joined: refScoreSignals and refSignalScore are those scorers as
// they were, kept here to prove it.
func TestOneScorerKeepsEveryScore(t *testing.T) {
	type fixture struct {
		signals    []GapSignal
		attachable bool
	}
	fixtures := func(ids []string) []fixture {
		var out []fixture
		add := func(fs ...GapSignal) {
			out = append(out, fixture{signals: fs, attachable: true}, fixture{signals: fs})
		}
		for i, a := range ids {
			add(GapSignal{Signal: a})
			add(GapSignal{Signal: a, Contributed: true})
			add(GapSignal{Signal: a}, GapSignal{Signal: a})
			for j, b := range ids {
				if j <= i {
					continue
				}
				add(GapSignal{Signal: a}, GapSignal{Signal: b})
				add(GapSignal{Signal: a, Stale: true}, GapSignal{Signal: b})
				add(GapSignal{Signal: a}, GapSignal{Signal: b, Contributed: true}, GapSignal{Signal: a})
				if k := (i + j + 1) % len(ids); k != i && k != j {
					add(GapSignal{Signal: a}, GapSignal{Signal: b}, GapSignal{Signal: ids[k], Weight: 0.05})
				}
			}
		}
		add(GapSignal{Signal: "no-such-signal"})
		add()
		return out
	}
	ids := func(signals []OwnershipSignal) []string {
		var out []string
		for _, s := range signals {
			out = append(out, s.ID)
		}
		return out
	}

	for use, c := range map[string]struct {
		ids    []string
		lookup func(string) (OwnershipSignal, bool)
	}{
		UseOwnedAsset: {ids(OwnershipSignals()), LookupOwnershipSignal},
		UseDuplicate:  {ids(DuplicateSignals()), DuplicateSignal},
	} {
		for _, f := range fixtures(c.ids) {
			score, decision := refScoreSignals(f.signals, f.attachable, c.lookup)
			if got := ScoreSignals(use, f.signals, f.attachable); got.Score != score || got.Decision != decision {
				t.Fatalf("%s %+v: %+v, before %v %s", use, f, got, score, decision)
			}
		}
	}

	for use, c := range map[string]struct {
		ids    []string
		score  func(ids, contributed []string) (int, bool)
		lookup func(string) (OwnershipSignal, bool)
	}{
		UseRelatedDomain:  {ids(HorizontalSignals()), HorizontalScore, LookupHorizontalSignal},
		UseInfrastructure: {ids(InfrastructureSignals()), InfrastructureScore, LookupInfrastructureSignal},
	} {
		for _, f := range fixtures(c.ids) {
			var found, lowered []string
			for _, s := range f.signals {
				found = append(found, s.Signal)
				if s.Lowered() && !slices.Contains(lowered, s.Signal) {
					lowered = append(lowered, s.Signal)
				}
			}
			confidence, strong := refSignalScore(found, lowered, c.lookup)
			if got, gotStrong := c.score(found, lowered); got != confidence || gotStrong != strong {
				t.Fatalf("%s %v (lowered %v): %d %v, before %d %v", use, found, lowered, got, gotStrong,
					confidence, strong)
			}
			got := ScoreSignals(use, idSignals(found, lowered), false)
			if got.Confidence != confidence || got.Strong != strong {
				t.Fatalf("%s %v (lowered %v): %+v, before %d %v", use, found, lowered, got, confidence, strong)
			}
		}
	}

	if got := ScoreSignals("no-such-use", []GapSignal{{Signal: "x"}}, true); got != (SignalScore{}) {
		t.Errorf("an unknown use rated %+v", got)
	}
}

// refScoreSignals is the corroboration scorer as it was (scoreSignals).
func refScoreSignals(signals []GapSignal, attachable bool, lookup func(string) (OwnershipSignal, bool)) (float64,
	string) {
	speaks := speakers(signals, lookup)
	found := map[string]bool{}
	count := map[string]int{}
	corroborating := map[string]bool{}
	strong := 0
	negative := false
	score := 0.0
	for _, s := range signals {
		def, ok := lookup(s.Signal)
		if !ok {
			continue
		}
		if def.Strength == StrengthNegative {
			negative = true
			score -= def.Weight
			continue
		}

		found[s.Signal] = true
		if speaks[def.observation()] != s.Signal {
			continue
		}
		count[s.Signal]++
		if !def.Tiebreaker {
			corroborating[s.Signal] = true
		}
		if def.Strength == StrengthStrong && !s.Lowered() {
			strong++
		}
		if count[s.Signal] <= signalCountedTimes {
			score += countedWeight(def, s)
		}
	}

	score = math.Max(0, math.Min(1, score))
	switch {
	case attachable && !negative && (strong >= 2 || (strong >= 1 && len(corroborating) >= 2)):
		return score, GapPropose
	case strong >= 1 || len(found) >= 2:
		return score, GapReview
	default:
		return score, GapWeak
	}
}

// refSignalScore is the noisy-OR scorer as it was (signalScore).
func refSignalScore(ids, contributed []string, lookup func(string) (OwnershipSignal, bool)) (int, bool) {
	seen := map[string]bool{}
	best := map[string]float64{}
	var observed []string
	kept, negative, strong := 1.0, false, false
	for _, id := range ids {
		if seen[id] {
			continue
		}
		s, ok := lookup(id)
		if !ok {
			continue
		}
		seen[id] = true
		if s.Strength == StrengthNegative {
			negative = true
			kept *= 1 - s.Weight
			continue
		}
		if s.Strength == StrengthStrong && !slices.Contains(contributed, id) {
			strong = true
		}
		o := s.observation()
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
