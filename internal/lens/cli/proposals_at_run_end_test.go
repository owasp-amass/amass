// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/review"
)

// A merge the enumeration applies when it ends is counted apart from the
// proposals awaiting a person, and its listing says so.
func TestMergesAtRunEndAreNotAwaitingReview(t *testing.T) {
	j := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	if _, err := j.SubmitDuplicates([]review.DuplicateProposal{
		{ID: "dup-a", Survivor: "acme university", SurvivorID: "1", Duplicate: "acme college", DuplicateID: "2",
			Score: 1, Decision: "propose", AtRunEnd: true},
		{ID: "dup-b", Survivor: "example college", SurvivorID: "3", Duplicate: "example inc", DuplicateID: "4",
			Score: 0.6, Decision: "propose"},
	}); err != nil {
		t.Fatal(err)
	}

	s, err := PendingProposalsSummary(j)
	if err != nil {
		t.Fatal(err)
	}
	if s.Merges != 1 || s.MergesAtRunEnd != 1 || s.Total != 1 {
		t.Errorf("summary = %+v, want one merge awaiting review and one at the run's end", s)
	}
	if line := s.Line(); !strings.Contains(line, "1 proposal(s) awaiting review") ||
		!strings.Contains(line, "1 merge(s) wait for the enumeration to end") {
		t.Errorf("line = %q", line)
	}

	listed, err := PendingProposalsTextLive(j, nil, ProposalPage{})
	if err != nil || !strings.HasPrefix(listed,
		"1 proposal(s) awaiting review, and 1 merge(s) the enumeration applies when it ends:") {
		t.Errorf("pending listing (%v):\n%s", err, listed)
	}

	entries, err := j.DuplicateEntries()
	if err != nil {
		t.Fatal(err)
	}
	text := review.FormatDuplicateEntries(entries)
	if strings.Count(text, "applied automatically when the enumeration ends") != 1 {
		t.Errorf("listing:\n%s", text)
	}

	// only merges at the run's end: nothing awaits a person
	j2 := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	if _, err := j2.SubmitDuplicates([]review.DuplicateProposal{{ID: "dup-a", Survivor: "acme university",
		SurvivorID: "1", Duplicate: "acme college", DuplicateID: "2", Score: 1, Decision: "propose",
		AtRunEnd: true}}); err != nil {
		t.Fatal(err)
	}
	if s, _ := PendingProposalsSummary(j2); s.Total != 0 || s.Line() != "1 merge(s) wait for the enumeration to end, which applies them" {
		t.Errorf("summary = %+v, line %q", s, s.Line())
	}
}
