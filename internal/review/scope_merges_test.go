// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// While two records of one organization wait to be merged, an asset proposed
// for both is reviewed once, for the survivor; rejecting the merge brings the
// duplicate's proposal back.
func TestScopeExpansionOfAPendingMergeIsReviewedOnce(t *testing.T) {
	j := &Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	if _, err := j.SubmitDuplicates([]DuplicateProposal{{ID: "dup-acme", Survivor: "acme university",
		SurvivorID: "1", Duplicate: "acme college", DuplicateID: "2", Score: 1, Decision: "propose",
		CreatedAt: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	for _, e := range []ScopeExpansion{
		{OrgID: "1", Org: "acme university", Asset: "acmeathletics.example", Confidence: 50, Status: ProposalPending},
		{OrgID: "2", Org: "acme college", Asset: "AcmeAthletics.example", Confidence: 50, Status: ProposalPending},
		{OrgID: "2", Org: "acme college", Asset: "acmealumni.example", Confidence: 45, Status: ProposalPending},
	} {
		if err := j.RecordScopeExpansion(e); err != nil {
			t.Fatal(err)
		}
	}

	status := func() map[string]string {
		all, err := j.ScopeExpansions()
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, e := range all {
			got[e.OrgID+" "+strings.ToLower(e.Asset)] = e.Status
		}
		return got
	}

	got := status()
	if got["1 acmeathletics.example"] != ProposalPending || got["2 acmeathletics.example"] != ProposalSuperseded ||
		got["2 acmealumni.example"] != ProposalPending {
		t.Fatalf("during the merge: %v", got)
	}
	if pending, err := j.PendingScopeExpansions(); err != nil || len(pending) != 2 {
		t.Errorf("pending = %v, %v", pending, err)
	}
	dupID := ScopeExpansionID("2", "", "AcmeAthletics.example")
	if _, err := DecideScopeExpansion(j, dupID, ProposalApplied, "jeff"); err == nil {
		t.Error("a superseded expansion was approved")
	}

	if err := j.RecordDuplicate(DuplicateOutcome{ProposalID: "dup-acme", Status: ProposalRejected,
		Reviewer: "jeff"}); err != nil {
		t.Fatal(err)
	}
	if got = status(); got["2 acmeathletics.example"] != ProposalPending {
		t.Errorf("after the merge was rejected: %v", got)
	}
}
