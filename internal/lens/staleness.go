// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// Evidence goes stale. A stored relationship keeps the time it was last
// seen, and so does the asset it belongs to (its source). When the asset
// was seen again and the relationship was not, for longer than the signal
// allows, a collector looked and the record was gone: a delegation moved
// after a sale, a PTR record outlived a host. A strong signal that rests on
// such a relationship counts as supporting, as one that rests on
// contributions does: it still adds its weight and corroborates, and
// cannot be the strong signal.
//
// The test is against the asset's own last sighting, not against today, so
// a database nobody has refreshed does not turn stale as a whole. A signal
// use names its window in the catalog (stale_after_days); one that names
// none does not age: a certificate is a dated, signed document whose
// relationships do not go away. options.evidence_age scales the windows,
// replaces one by its signal's ID, or turns the test off
// (graph.EvidenceAgePolicy).

// stalenessJudge tells the strong signals whose evidence is stale. It reads
// a relationship and its source once per search, and only for the evidence
// of strong signals that have a window.
type stalenessJudge struct {
	ctx      context.Context
	g        graph.Graph
	edges    graph.EdgeEvidenceReader
	seen     map[string]time.Time
	out      map[string][]graph.Relation
	inferred map[string]bool
}

func newStalenessJudge(ctx context.Context, g graph.Graph) *stalenessJudge {
	j := &stalenessJudge{ctx: ctx, g: g, seen: map[string]time.Time{}, out: map[string][]graph.Relation{},
		inferred: map[string]bool{}}
	j.edges, _ = g.(graph.EdgeEvidenceReader)
	return j
}

// stale reports whether the signal's evidence is stale: the signal has a
// window, and every way its evidence holds (each a witness chain) has a
// relationship in it that was not seen again within the window of the last
// time its source was.
func (j *stalenessJudge) stale(def OwnershipSignal, ways [][]graph.WitnessEdge) bool {
	if j == nil || len(ways) == 0 {
		return false
	}
	window, ok := graph.StaleAfter(j.g, def.ID, def.StaleAfterDays)
	if !ok {
		return false
	}

	for _, way := range ways {
		if !slices.ContainsFunc(way, func(w graph.WitnessEdge) bool { return j.edgeStale(w, window) }) {
			return false
		}
	}
	return true
}

// edgeStale reports whether a witness's stored relationship was last seen
// more than the window before its source was. A witness that is no stored
// relationship (a matched value), one whose times are not known, and one a
// decision keeps (an ownership Amass AI or a person recorded) are not.
func (j *stalenessJudge) edgeStale(w graph.WitnessEdge, window time.Duration) bool {
	if w.EdgeID == "" {
		return false
	}

	rel, ok := j.relation(w)
	if !ok || rel.LastSeen.IsZero() || j.keptByDecision(rel.ID) {
		return false
	}
	src := j.lastSeen(rel.FromID)
	return !src.IsZero() && src.Sub(rel.LastSeen) > window
}

// relation finds the witness's stored relationship among those that leave
// its source with its label; a witness can name the two ends in either
// order.
func (j *stalenessJudge) relation(w graph.WitnessEdge) (graph.Relation, bool) {
	for _, from := range []string{w.FromID, w.ToID} {
		if from == "" {
			continue
		}

		key := from + "\x00" + w.Label
		rels, read := j.out[key]
		if !read {
			rels, _ = j.g.Edges(j.ctx, from, "out", w.Label, time.Time{})
			j.out[key] = rels
		}
		for _, r := range rels {
			if r.ID == w.EdgeID {
				return r, true
			}
		}
	}
	return graph.Relation{}, false
}

// lastSeen is when the asset was last seen, or the zero time when it
// cannot be read.
func (j *stalenessJudge) lastSeen(id string) time.Time {
	if t, ok := j.seen[id]; ok {
		return t
	}

	var t time.Time
	if a, err := j.g.GetAsset(j.ctx, id); err == nil {
		t = a.LastSeen
	}
	j.seen[id] = t
	return t
}

// keptByDecision reports whether one of the relationship's sources is a
// decision or a contribution (graph.IsInferenceSource): nothing sees such
// a relationship again, so its age is not its last sighting. One whose
// sources cannot be read is judged by its times.
func (j *stalenessJudge) keptByDecision(edgeID string) bool {
	if kept, ok := j.inferred[edgeID]; ok {
		return kept
	}

	kept := false
	if j.edges != nil {
		if ev, err := j.edges.EdgeEvidence(j.ctx, edgeID, graph.MaxEdgeRead); err == nil {
			kept = slices.ContainsFunc(ev, func(e graph.Evidence) bool { return graph.IsInferenceSource(e.SourceID) })
		}
	}
	j.inferred[edgeID] = kept
	return kept
}

// mark sets Stale on each strong signal whose evidence, its witness chain,
// is stale.
func (j *stalenessJudge) mark(signals []GapSignal, lookup func(string) (OwnershipSignal, bool)) {
	for i, s := range signals {
		if def, ok := lookup(s.Signal); ok && def.Strength == StrengthStrong {
			signals[i].Stale = j.stale(def, [][]graph.WitnessEdge{s.Witness})
		}
	}
}

// signalChains gathers each candidate's witness chains by signal, for the
// scorers that keep one list of signal IDs per candidate.
type signalChains map[string][][]graph.WitnessEdge

func (s signalChains) add(candidate, signalID string, witness []graph.WitnessEdge) {
	key := candidate + "\x00" + signalID
	s[key] = append(s[key], witness)
}

// stale returns the candidate's strong signals among ids whose evidence is
// stale.
func (s signalChains) stale(j *stalenessJudge, candidate string, ids []string,
	lookup func(string) (OwnershipSignal, bool)) []string {
	var out []string
	for _, id := range ids {
		if def, ok := lookup(id); ok && def.Strength == StrengthStrong && j.stale(def, s[candidate+"\x00"+id]) {
			out = append(out, id)
		}
	}
	return out
}

// validStaleAfter checks a signal's window: a whole number of days that is
// not negative, and none on a negative signal, which is never the strong
// one.
func validStaleAfter(s OwnershipSignal) error {
	switch {
	case s.StaleAfterDays < 0:
		return fmt.Errorf("signal %s: stale_after_days must not be negative", s.ID)
	case s.StaleAfterDays > 0 && s.Strength == StrengthNegative:
		return fmt.Errorf("signal %s: a negative signal's evidence does not age", s.ID)
	}
	return nil
}

// staleAfterSentence says when a signal's evidence goes stale, for the
// catalogs' documentation; it is empty for a signal that does not age.
func staleAfterSentence(s OwnershipSignal) string {
	if s.StaleAfterDays <= 0 {
		return ""
	}
	return fmt.Sprintf("when a record it rests on was not seen again within %d days of the last time the "+
		"asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes "+
		"the window)", s.StaleAfterDays)
}

// writeStaleAfter documents when a signal's evidence goes stale, in a
// signal's section of the documentation.
func writeStaleAfter(b *strings.Builder, s OwnershipSignal) {
	if t := staleAfterSentence(s); t != "" {
		fmt.Fprintf(b, "\n**Goes stale:** %s.\n", t)
	}
}

// writeStaleAfterText is when a signal's evidence goes stale, for a
// terminal.
func writeStaleAfterText(b *strings.Builder, s OwnershipSignal) {
	if s.StaleAfterDays > 0 {
		fmt.Fprintf(b, "  Goes stale: after %d days without being seen again with its asset\n", s.StaleAfterDays)
	}
}
