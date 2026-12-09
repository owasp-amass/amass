// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"path/filepath"
	"slices"
	"strings"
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

// A pending merge found again choosing the other record to keep, on no
// weaker evidence, takes the newer choice: a family proposal recorded before
// a renamed institution's current record was preferred is turned around.
func TestPendingMergeTakesTheNewerSurvivor(t *testing.T) {
	j := &Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	old := DuplicateProposal{ID: "dup-acme", Survivor: "acme college", SurvivorID: "1", Duplicate: "acme university",
		DuplicateID: "2", Decision: "review", CreatedAt: time.Now().Add(-time.Hour)}
	if _, err := j.SubmitDuplicates([]DuplicateProposal{old}); err != nil {
		t.Fatal(err)
	}
	turned := old
	turned.Survivor, turned.SurvivorID, turned.Duplicate, turned.DuplicateID = "acme university", "2", "acme college", "1"
	turned.CreatedAt = time.Now()
	if _, err := j.SubmitDuplicates([]DuplicateProposal{turned}); err != nil {
		t.Fatal(err)
	}
	state, err := j.DuplicateState()
	if err != nil {
		t.Fatal(err)
	}
	if e := state["dup-acme"]; e.Proposal.SurvivorID != "2" || !e.Proposal.CreatedAt.Equal(old.CreatedAt) {
		t.Errorf("pending proposal = %+v, want acme university kept", e.Proposal)
	}

	// the first choice found again on the same evidence does not turn it back
	if _, err := j.SubmitDuplicates([]DuplicateProposal{old}); err != nil {
		t.Fatal(err)
	}
	if state, _ = j.DuplicateState(); state["dup-acme"].Proposal.SurvivorID != "2" {
		t.Error("the same evidence turned the merge back")
	}
	// new evidence for the first choice does
	backed := old
	backed.SignalIDs = []string{"shared_registry_identifier"}
	if _, err := j.SubmitDuplicates([]DuplicateProposal{backed}); err != nil {
		t.Fatal(err)
	}
	if state, _ = j.DuplicateState(); state["dup-acme"].Proposal.SurvivorID != "1" {
		t.Error("new evidence did not turn the merge back")
	}

	weaker := old
	weaker.Score = -1
	if _, err := j.SubmitDuplicates([]DuplicateProposal{weaker}); err != nil {
		t.Fatal(err)
	}
	if state, _ = j.DuplicateState(); state["dup-acme"].Proposal.SurvivorID != "1" {
		t.Error("a weaker proposal turned the merge around again")
	}
}

// The pending merges that join one institution's records are found from any
// of its records, and the listing says they are approved together.
func TestInstitutionMerges(t *testing.T) {
	j := &Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	if _, err := j.SubmitDuplicates([]DuplicateProposal{
		{ID: "dup-a", Survivor: "acme university", SurvivorID: "1", Duplicate: "acme college", DuplicateID: "2",
			Decision: "review", CreatedAt: time.Now()},
		{ID: "dup-b", Survivor: "acme university", SurvivorID: "1", Duplicate: "acme univ", DuplicateID: "3",
			Decision: "review", CreatedAt: time.Now()},
		{ID: "dup-c", Survivor: "widgets", SurvivorID: "8", Duplicate: "widgets inc", DuplicateID: "9",
			Decision: "review", CreatedAt: time.Now()},
	}); err != nil {
		t.Fatal(err)
	}
	for _, org := range []string{"1", "2", "3"} {
		if got := InstitutionMerges(j, org); !slices.Equal(got, []string{"dup-a", "dup-b"}) {
			t.Errorf("from %s: %v", org, got)
		}
	}
	if got := InstitutionMerges(j, "8"); !slices.Equal(got, []string{"dup-c"}) {
		t.Errorf("widgets: %v", got)
	}

	entries, err := j.DuplicateEntries()
	if err != nil {
		t.Fatal(err)
	}
	text := FormatDuplicateEntries(entries)
	if !strings.Contains(text, "and 1 more of the same institution, approved with it (-only for just this one): dup-b") {
		t.Errorf("listing:\n%s", text)
	}
}

// A pending merge whose duplicate an applied merge joined into another record
// keeps that record: the other record joins it, not the other way, so an
// institution's evidence is not merged into its smaller record.
func TestPendingMergeKeepsTheRecordAMergeKept(t *testing.T) {
	j := &Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	if _, err := j.SubmitDuplicates([]DuplicateProposal{
		{ID: "dup-a", Survivor: "acme college", SurvivorID: "1", Duplicate: "acme university", DuplicateID: "2",
			Score: 1, Decision: "review", CreatedAt: time.Now()},
		{ID: "dup-b", Survivor: "acme university", SurvivorID: "3", Duplicate: "acme university", DuplicateID: "2",
			Score: 0.35, Decision: "review", CreatedAt: time.Now()},
	}); err != nil {
		t.Fatal(err)
	}
	if err := j.RecordDuplicate(DuplicateOutcome{ProposalID: "dup-a", Status: ProposalApplied, Reviewer: "jeff",
		Merge: &MergeRecord{SurvivorID: "1", DuplicateID: "2"}}); err != nil {
		t.Fatal(err)
	}

	state, err := j.DuplicateState()
	if err != nil {
		t.Fatal(err)
	}
	b := state["dup-b"]
	if b == nil || b.Status != ProposalPending || b.Proposal.SurvivorID != "1" || b.Proposal.DuplicateID != "3" {
		t.Fatalf("dup-b = %+v, want record 3 merged into the kept record 1", b)
	}
}
