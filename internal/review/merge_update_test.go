// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// A pending merge proposal found again on stronger evidence carries the new
// evidence and score; one found again on the same or weaker evidence, or one
// already decided, is left as it was.
func TestPendingMergeTakesStrongerEvidence(t *testing.T) {
	j := &Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	first := DuplicateProposal{ID: "dup-utica", Survivor: "utica university", SurvivorID: "1", Duplicate: "utica college",
		DuplicateID: "2", Score: 0.35, Decision: "review", SignalIDs: []string{"same_brand_name", "shared_location"},
		CreatedAt: time.Now().Add(-time.Hour)}
	if added, err := j.SubmitDuplicates([]DuplicateProposal{first}); err != nil || len(added) != 1 {
		t.Fatalf("first = %v, %v", added, err)
	}

	same := first
	same.CreatedAt = time.Now()
	stronger := first
	stronger.Score, stronger.Decision = 0.85, "propose"
	stronger.SignalIDs = append(slices.Clone(first.SignalIDs), "shared_registry_identifier")
	stronger.CreatedAt = time.Now()
	for _, p := range []DuplicateProposal{same, stronger} {
		if added, err := j.SubmitDuplicates([]DuplicateProposal{p}); err != nil || len(added) != 0 {
			t.Fatalf("found again: added %v, %v", added, err)
		}
	}

	state, err := j.DuplicateState()
	if err != nil {
		t.Fatal(err)
	}
	e := state["dup-utica"]
	if e == nil || e.Status != ProposalPending || e.Proposal.Score != 0.85 ||
		!slices.Contains(e.Proposal.SignalIDs, "shared_registry_identifier") ||
		!e.Proposal.CreatedAt.Equal(first.CreatedAt) {
		t.Fatalf("pending proposal = %+v", e)
	}

	if err := j.RecordDuplicate(DuplicateOutcome{ProposalID: "dup-utica", Status: ProposalRejected,
		Reviewer: "jeff"}); err != nil {
		t.Fatal(err)
	}
	strongest := stronger
	strongest.Score = 1
	if _, err := j.SubmitDuplicates([]DuplicateProposal{strongest}); err != nil {
		t.Fatal(err)
	}
	if state, err = j.DuplicateState(); err != nil || state["dup-utica"].Status != ProposalRejected ||
		state["dup-utica"].Proposal.Score != 0.85 {
		t.Errorf("a rejected proposal changed: %+v, %v", state["dup-utica"], err)
	}
}
