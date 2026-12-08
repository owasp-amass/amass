// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/lens"
)

// A pending ownership proposal found again on stronger evidence carries the
// new decision and score; one found again on the same or weaker evidence, or
// one already decided, is left as it was.
func TestPendingOwnershipTakesStrongerEvidence(t *testing.T) {
	j := &Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	first := ownershipFor("1", "50")
	first.Score, first.SignalIDs, first.CreatedAt = 0.45, []string{"shared-registrant-details"}, time.Now().Add(-time.Hour)
	if added, err := j.SubmitOwnership([]OwnershipProposal{first}); err != nil || len(added) != 1 {
		t.Fatalf("first = %v, %v", added, err)
	}

	weaker := first
	weaker.Score, weaker.Decision = 0.2, lens.GapWeak
	stronger := first
	stronger.Score, stronger.Decision = 0.85, lens.GapPropose
	stronger.SignalIDs = []string{"shared-registrant-details", "shared-registrant-email-domain"}
	stronger.CreatedAt = time.Now()
	for _, p := range []OwnershipProposal{weaker, stronger} {
		if added, err := j.SubmitOwnership([]OwnershipProposal{p}); err != nil || len(added) != 0 {
			t.Fatalf("found again: added %v, %v", added, err)
		}
	}

	state, err := j.OwnershipState()
	if err != nil {
		t.Fatal(err)
	}
	e := state[first.ID]
	if e == nil || e.Status != ProposalPending || e.Proposal.Decision != lens.GapPropose ||
		e.Proposal.Score != 0.85 || !e.Proposal.CreatedAt.Equal(first.CreatedAt) {
		t.Fatalf("pending proposal = %+v", e)
	}

	if err := j.RecordOwnership(OwnershipOutcome{ProposalID: first.ID, Status: ProposalRejected,
		Reviewer: "jeff"}); err != nil {
		t.Fatal(err)
	}
	strongest := stronger
	strongest.Score = 1
	if _, err := j.SubmitOwnership([]OwnershipProposal{strongest}); err != nil {
		t.Fatal(err)
	}
	if state, err = j.OwnershipState(); err != nil || state[first.ID].Status != ProposalRejected ||
		state[first.ID].Proposal.Score != 0.85 {
		t.Errorf("a rejected proposal changed: %+v, %v", state[first.ID], err)
	}
}
