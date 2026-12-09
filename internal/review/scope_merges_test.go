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
		{OrgID: "2", Org: "acme college", Asset: "AcmeAthletics.example", Confidence: 50, Status: ProposalPending,
			Advice: &ScopeAdvice{Model: "model m", Decision: ScopeAdviceAdmit, Confidence: 72}},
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
	pending, err := j.PendingScopeExpansions()
	if err != nil || len(pending) != 2 {
		t.Fatalf("pending = %v, %v", pending, err)
	}
	for _, e := range pending {
		if e.OrgID == "1" && (e.Advice == nil || e.Advice.Confidence != 72) {
			t.Errorf("the survivor's expansion lacks the set-aside one's advice: %+v", e.Advice)
		}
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

// An applied merge moves the duplicate's expansions to the survivor: an
// approved domain stays in its footprint, a pending one it already has is
// set aside, and undoing the merge gives them back.
func TestAppliedMergeMovesScopeExpansions(t *testing.T) {
	j := &Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	if _, err := j.SubmitDuplicates([]DuplicateProposal{{ID: "dup-acme", Survivor: "acme university",
		SurvivorID: "1", Duplicate: "acme college", DuplicateID: "2", Score: 1, Decision: "propose",
		CreatedAt: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	for _, e := range []ScopeExpansion{
		{OrgID: "1", Org: "acme university", Asset: "acmeathletics.example", Confidence: 50, Status: ProposalPending},
		{OrgID: "2", Org: "acme college", Asset: "acmeathletics.example", Confidence: 50, Status: ProposalPending},
		{OrgID: "2", Org: "acme college", Asset: "acmealumni.example", Confidence: 80, Status: ProposalApplied,
			Reviewer: "jeff"},
	} {
		if err := j.RecordScopeExpansion(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := j.RecordDuplicate(DuplicateOutcome{ProposalID: "dup-acme", Status: ProposalApplied, Reviewer: "jeff",
		Merge: &MergeRecord{SurvivorID: "1", DuplicateID: "2"}}); err != nil {
		t.Fatal(err)
	}

	all, err := j.ScopeExpansions()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range all {
		if e.OrgID != "1" || e.Org != "acme university" {
			t.Errorf("%s was not moved to the survivor: %s %s", e.Asset, e.OrgID, e.Org)
		}
	}
	got := map[string]string{}
	for _, e := range all {
		got[e.ID] = e.Status
	}
	if got[ScopeExpansionID("2", "", "acmeathletics.example")] != ProposalSuperseded ||
		got[ScopeExpansionID("1", "", "acmeathletics.example")] != ProposalPending {
		t.Errorf("statuses = %v", got)
	}
	if admitted := j.AdmittedDomains()([]string{"1"}); len(admitted) != 1 || admitted[0] != "acmealumni.example" {
		t.Errorf("survivor admits %v, want the duplicate's approved domain", admitted)
	}

	if err := j.RecordDuplicate(DuplicateOutcome{ProposalID: "dup-acme", Status: ProposalRetracted,
		Reviewer: "jeff", RestoredID: "3"}); err != nil {
		t.Fatal(err)
	}
	if admitted := j.AdmittedDomains()([]string{"3"}); len(admitted) != 1 {
		t.Errorf("the restored organization admits %v", admitted)
	}
}

// A survivor's own pending expansion of an asset the merge brought to it
// applied is set aside: the asset is the survivor's already.
func TestAppliedMergeSettlesTheSurvivorsPendingExpansion(t *testing.T) {
	j := &Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	if _, err := j.SubmitDuplicates([]DuplicateProposal{{ID: "dup-acme", Survivor: "acme university",
		SurvivorID: "1", Duplicate: "acme college", DuplicateID: "2", Score: 1, Decision: "propose",
		CreatedAt: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	for _, e := range []ScopeExpansion{
		{OrgID: "1", Org: "acme university", Asset: "acmeathletics.example", Confidence: 50, Status: ProposalPending},
		{OrgID: "2", Org: "acme college", Asset: "acmeathletics.example", Confidence: 86, Status: ProposalApplied,
			Reviewer: "amass-ai (model m)"},
	} {
		if err := j.RecordScopeExpansion(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := j.RecordDuplicate(DuplicateOutcome{ProposalID: "dup-acme", Status: ProposalApplied, Reviewer: "jeff",
		Merge: &MergeRecord{SurvivorID: "1", DuplicateID: "2"}}); err != nil {
		t.Fatal(err)
	}

	pending, err := j.PendingScopeExpansions()
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Errorf("pending = %+v, want the survivor's own proposal set aside", pending)
	}
	if admitted := j.AdmittedDomains()([]string{"1"}); len(admitted) != 1 || admitted[0] != "acmeathletics.example" {
		t.Errorf("survivor admits %v", admitted)
	}
}

// The domains the expansion applied by itself are unvetted; those a person
// approved are not.
func TestUnvettedDomains(t *testing.T) {
	j := &Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	for _, e := range []ScopeExpansion{
		{OrgID: "1", Asset: "acmeathletics.example", Status: ProposalApplied, Reviewer: AutomaticReviewer},
		{OrgID: "1", Asset: "acmealumni.example", Status: ProposalApplied, Reviewer: "amass-ai (model m)"},
		{OrgID: "1", Asset: "acmeevents.example", Status: ProposalApplied, Reviewer: "jeff"},
		{OrgID: "1", Asset: "acmestore.example", Status: ProposalPending},
		{OrgID: "2", Asset: "other.example", Status: ProposalApplied, Reviewer: AutomaticReviewer},
	} {
		if err := j.RecordScopeExpansion(e); err != nil {
			t.Fatal(err)
		}
	}
	got := j.UnvettedDomains()([]string{"1"})
	if want := []string{"acmealumni.example", "acmeathletics.example"}; !slices.Equal(got, want) {
		t.Errorf("unvetted = %v, want %v", got, want)
	}
	var none *Journal
	if none.UnvettedDomains() != nil {
		t.Error("a missing journal gave unvetted domains")
	}
}

// One admission counts for every record of an institution a pending merge
// joins: the asset a model turned down for one record, or that waits for
// review for another, reads as admitted; a person's own decision on a
// record stands.
func TestAdmissionCountsForTheInstitution(t *testing.T) {
	j := &Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	for _, p := range []DuplicateProposal{
		{ID: "dup-a", Survivor: "acme university", SurvivorID: "1", Duplicate: "acme college", DuplicateID: "2",
			Decision: "review", CreatedAt: time.Now()},
		{ID: "dup-b", Survivor: "acme university", SurvivorID: "1", Duplicate: "acme univ", DuplicateID: "3",
			Decision: "review", CreatedAt: time.Now()},
	} {
		if _, err := j.SubmitDuplicates([]DuplicateProposal{p}); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range []ScopeExpansion{
		{OrgID: "2", Org: "acme college", Asset: "acmeathletics.example", Status: ProposalApplied,
			Reviewer: "amass-ai (model m)", DecidedConfidence: 90},
		{OrgID: "1", Org: "acme university", Asset: "acmeathletics.example", Status: ProposalRejected,
			Reviewer: "amass-ai (model m)"},
		{OrgID: "3", Org: "acme univ", Asset: "acmeathletics.example", Status: ProposalPending},
		{OrgID: "1", Org: "acme university", Asset: "acmestore.example", Status: ProposalApplied, Reviewer: "jeff"},
		{OrgID: "2", Org: "acme college", Asset: "acmestore.example", Status: ProposalRejected, Reviewer: "jeff"},
		{OrgID: "9", Org: "widgets", Asset: "acmeathletics.example", Status: ProposalPending},
	} {
		if err := j.RecordScopeExpansion(e); err != nil {
			t.Fatal(err)
		}
	}

	all, err := j.ScopeExpansions()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, e := range all {
		got[e.OrgID+" "+e.Asset] = e.Status
	}
	for k, want := range map[string]string{
		"1 acmeathletics.example": ProposalApplied,
		"2 acmeathletics.example": ProposalApplied,
		"3 acmeathletics.example": ProposalApplied,
		"1 acmestore.example":     ProposalApplied,
		"2 acmestore.example":     ProposalRejected,
		"9 acmeathletics.example": ProposalPending,
	} {
		if got[k] != want {
			t.Errorf("%s: %s, want %s", k, got[k], want)
		}
	}
	if admitted := j.AdmittedDomains()([]string{"3"}); !slices.Contains(admitted, "acmeathletics.example") {
		t.Errorf("record 3 admits %v", admitted)
	}
}
