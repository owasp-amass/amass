// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/review"
)

// Proposals ask the same question more than once in two ways. A name found
// in several records is asked about once for each, and deciding one decides
// them all: they are listed as one proposal (nameRecords). Several assets
// proposed for one organization on the same evidence are each a decision of
// their own, and a person can make them together: PendingRecord.Alike is the
// same for them, and ExplainAlike explains them as one.

// nameRecords keeps, of the pending proposals of one name in one field, the
// first, and counts the others with it.
type nameRecords map[string]*rankedRecord

// folds adds r to the proposal of its name already listed, and reports
// whether there is one; the first of a name is kept as x.
func (n nameRecords) folds(x *rankedRecord) bool {
	if x.rec.sameName == "" {
		return false
	}
	first, ok := n[x.rec.sameName]
	if !ok {
		n[x.rec.sameName] = x
		return false
	}
	first.rec.entities = append(slices.Clone(first.rec.entities), x.rec.entities...)
	first.others++
	return true
}

// alikeNouns are the assets asked about together, by type.
var alikeNouns = map[string]string{"FQDN": "domains", "Netblock": "networks", "AutonomousSystem": "network operators",
	"IPAddress": "addresses"}

func alikeNoun(assetType string) string {
	if n, ok := alikeNouns[assetType]; ok {
		return n
	}
	return "assets"
}

// alikeKey is the same for proposals of one kind that would give one
// organization assets of one type on the same evidence.
func alikeKey(kind, orgID, assetType string, evidence []string) string {
	sorted := slices.Sorted(slices.Values(evidence))
	return strings.Join(append([]string{kind, orgID, assetType}, sorted...), "\x00")
}

// ExplainAlike explains pending proposals asked together, all of one
// PendingRecord.Alike, as one: each asset stands for all of them.
func ExplainAlike(j *review.Journal, ids []string, name NameOf) (Explanation, error) {
	if j == nil {
		return Explanation{}, errors.New("no review journal is configured")
	}
	if name == nil {
		name = recordedName
	}
	kinds, recs, err := listedKinds(j)
	if err != nil {
		return Explanation{}, err
	}
	var found []record
	for i := range kinds {
		for _, r := range recs[i].records() {
			if slices.Contains(ids, r.id) && r.isPending() {
				found = append(found, r)
			}
		}
	}
	if len(found) < 2 || slices.ContainsFunc(found, func(r record) bool {
		return r.alike == "" || r.alike != found[0].alike
	}) {
		return Explanation{}, errors.New("these proposals are not asked together")
	}

	x := explained{journal: j, name: name, each: fmt.Sprintf("each of these %d %s", len(found), found[0].alikeOf)}
	out := found[0].explain(x)
	out.describe, out.named = nil, ProposedAsset{}
	out.Notes, out.Advice = nil, nil
	says := map[string]int{}
	for _, r := range found {
		if a := r.explain(explained{journal: j, name: name}).Advice; a != nil {
			says[a.Says]++
		}
	}
	for _, s := range []string{adviceApproves, adviceRejects, adviceUnsure} {
		if n := says[s]; n > 0 {
			which := fmt.Sprintf("%d of them", n)
			if n == len(found) {
				which = "all of them"
			}
			out.Notes = append(out.Notes, "The AI model "+strings.Replace(s, "this", which, 1)+onWhich(s, which)+".")
		}
	}
	return out, nil
}

// onWhich completes an answer that names nothing.
func onWhich(says, which string) string {
	if strings.Contains(says, "this") {
		return ""
	}
	return " about " + which
}
