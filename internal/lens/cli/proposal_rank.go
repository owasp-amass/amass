// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/review"
)

// The pending proposals are ranked so the most pressing comes first: what
// settles which organization is which, then what brings in the most assets,
// then the surest, and last the merges the enumeration applies itself.
const (
	// rankSettles is a merge or an identity correction: deciding it changes
	// which organization the other proposals are about, so it goes first.
	rankSettles = iota
	// rankAdds is a proposal that brings assets in when it is approved.
	rankAdds
	// rankRest is every other proposal, the surest first.
	rankRest
	// rankAtRunEnd is a merge the enumeration applies when it ends: it
	// waits for the run, not for a person.
	rankAtRunEnd
)

// rankedRecord is one pending proposal, with its kind, its text and where
// it ranks.
type rankedRecord struct {
	kind proposalKind
	rec  record
	text string
	rank int
	// others are the pending proposals of the same name decided with it.
	others int
}

// rankOf is where a pending proposal of kind ranks.
func rankOf(kind string, r record) int {
	switch {
	case r.atRunEnd:
		return rankAtRunEnd
	case kind == "merge" || kind == "identity":
		return rankSettles
	case r.adds > 0:
		return rankAdds
	}
	return rankRest
}

// reason says in a few words why a proposal ranks where it does.
func (x rankedRecord) reason() string {
	score := ""
	if x.rec.scored {
		score = fmt.Sprintf("score %.2f", x.rec.sure)
	}
	var why string
	switch x.rank {
	case rankSettles:
		if x.kind.name == "merge" {
			why = "settles which organization is which, so the proposals about either are decided once"
		} else {
			why = "corrects an organization's identity, which the proposals about it rely on"
		}
	case rankAdds:
		why = fmt.Sprintf("brings in %d asset%s", x.rec.adds, plural(x.rec.adds, "", "s"))
	case rankAtRunEnd:
		return "applied when the enumeration ends, unless it is decided sooner"
	default:
		if score == "" {
			return "has no score: a judgment call"
		}
		return score
	}
	if score != "" {
		why += "; " + score
	}
	return why
}

// plainReason is reason in the words of a person who reads the web
// interface.
func (x rankedRecord) plainReason() string {
	var says []string
	switch {
	case x.rank == rankAtRunEnd:
		return "Amass decides it when the enumeration ends, unless you do first."
	case x.rank == rankSettles && x.kind.name == "merge":
		says = append(says, "Best decided first: it settles which record is which organization.")
	case x.rank == rankSettles:
		says = append(says, "Best decided first: other questions rely on it.")
	case x.rank == rankAdds:
		says = append(says, fmt.Sprintf("Brings in %d more %s.", x.rec.adds, plural(x.rec.adds, "asset", "assets")))
	}
	if x.rec.scored {
		s := strengthOf(x.rec.sure)
		says = append(says, fmt.Sprintf("The evidence is %s (%d of 100).", s.Word, s.Score))
	}
	return strings.Join(says, " ")
}

// rankPending lists the proposals awaiting a decision whose assets exists
// says are all stored, the most pressing first: by rank, then the surest
// (a proposal with no score after those with one), then the oldest. stale
// counts the pending proposals left out because their assets are gone. The
// proposals of one name, decided together, are one (nameRecords).
func rankPending(j *review.Journal, exists EntityExists) (out []rankedRecord, stale int, err error) {
	kinds, recs, err := listedKinds(j)
	if err != nil {
		return nil, 0, err
	}
	names := nameRecords{}
	var kept []*rankedRecord
	for i, k := range kinds {
		recs[i].each(func(r record, text string) {
			if !r.isPending() {
				return
			}
			if !live(exists, r.entities...) {
				stale++
				return
			}
			if x := (&rankedRecord{kind: k, rec: r, text: text, rank: rankOf(k.name, r)}); !names.folds(x) {
				kept = append(kept, x)
			}
		})
	}
	for _, x := range kept {
		if x.others > 0 {
			x.text = strings.TrimRight(x.text, "\n") + fmt.Sprintf("\n  and %d more of this name, decided with it\n", x.others)
		}
		out = append(out, *x)
	}
	sort.SliceStable(out, func(a, b int) bool {
		x, y := out[a], out[b]
		if x.rank != y.rank {
			return x.rank < y.rank
		}
		if x.rank == rankAdds && x.rec.adds != y.rec.adds {
			return x.rec.adds > y.rec.adds
		}
		if x.rec.scored != y.rec.scored {
			return x.rec.scored
		}
		if x.rec.sure != y.rec.sure {
			return x.rec.sure > y.rec.sure
		}
		return x.rec.created.Before(y.rec.created)
	})
	return out, stale, nil
}

// decideCommand is the command that approves a proposal, with what a name
// proposal must also say.
func decideCommand(id string) string {
	if review.IsNameKindProposal(id) {
		return "amass review approve " + id + " -as person (or organization)"
	}
	return "amass review approve " + id
}

// rankedText writes one ranked proposal: its place, kind and why it ranks
// there, its text indented under it, what it came from when origin says so,
// and how to approve or reject it.
func (x rankedRecord) rankedText(place int, origin string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d. %s · %s\n", place, x.kind.name, x.reason())
	for _, line := range strings.Split(strings.TrimRight(x.text, "\n"), "\n") {
		b.WriteString("   " + line + "\n")
	}
	if origin != "" {
		fmt.Fprintf(&b, "   raised during: %s\n", origin)
	}
	fmt.Fprintf(&b, "   decide: %s, or amass review reject %s\n", decideCommand(x.rec.id), x.rec.id)
	return b.String()
}

// rankedEntry is one ranked proposal, for JSON.
type rankedEntry struct {
	Rank   int    `json:"rank"`
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
	Text   string `json:"text"`
}

// percent turns a confidence out of 100 into a score from 0 to 1.
func percent(confidence int) float64 { return float64(confidence) / 100 }
