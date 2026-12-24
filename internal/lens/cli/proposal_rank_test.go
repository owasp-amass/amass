// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// rankedJournal holds one proposal of each rank, recorded in the reverse of
// the order they rank in, so the listing's order comes from the ranking and
// not from the journal: a name to decide (no score), a relation (sure), a
// scope expansion that brings in three assets, a merge the enumeration
// applies at its end, a merge waiting for a person, a decided merge, and an
// unsure relation.
func rankedJournal(t *testing.T) *review.Journal {
	t.Helper()
	j := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	if _, err := j.SubmitNameKinds([]review.NameKindProposal{{
		ID:       review.NameKindProposalID("rec-1", "person", "Helpdesk"),
		RecordID: "rec-1", RecordType: "ContactRecord", Label: "person", Name: "Helpdesk"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := j.SubmitRelations([]review.RelationProposal{
		{ID: review.RelationProposalID("org_unit", "org-1", "org_unit", "org-2"), Kind: "org_unit",
			FromID: "org-1", From: "Acme Corp", Label: "org_unit", ToID: "org-2", To: "Acme Labs",
			Confidence: 40, Status: review.ProposalPending},
		{ID: review.RelationProposalID("org_unit", "org-1", "org_unit", "org-3"), Kind: "org_unit",
			FromID: "org-1", From: "Acme Corp", Label: "org_unit", ToID: "org-3", To: "Acme Arts",
			Confidence: 90, Status: review.ProposalPending},
	}); err != nil {
		t.Fatal(err)
	}
	if err := j.RecordScopeExpansion(review.ScopeExpansion{OrgID: "org-1", Org: "Acme Corp",
		Asset: "acme-arts.example", Confidence: 70, Status: review.ProposalPending,
		Gains: []review.ScopeGain{{ID: "g1", Type: "FQDN", Asset: "www.acme-arts.example"},
			{ID: "g2", Type: "FQDN", Asset: "mail.acme-arts.example"},
			{ID: "g3", Type: "IPAddress", Asset: "192.0.2.7"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := j.SubmitDuplicates([]review.DuplicateProposal{
		{ID: "dup-run", Survivor: "example college", SurvivorID: "org-5", Duplicate: "example inc",
			DuplicateID: "org-6", Score: 1, Decision: "propose", AtRunEnd: true},
		{ID: "dup-acme", Survivor: "acme corp", SurvivorID: "org-1", Duplicate: "acme corporation",
			DuplicateID: "org-4", Score: 0.6, Decision: "propose"},
		{ID: "dup-done", Survivor: "acme corp", SurvivorID: "org-1", Duplicate: "acme co",
			DuplicateID: "org-7", Score: 0.9, Decision: "propose"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := j.RecordDuplicate(review.DuplicateOutcome{ProposalID: "dup-done", Status: review.ProposalRejected,
		Reviewer: "jeff", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	return j
}

// The pending proposals are listed most pressing first: the merge a person
// decides, then what brings in assets, then the surest, then what has no
// score, and last the merge the enumeration applies itself. A decided
// proposal is not listed.
func TestPendingProposalsAreRanked(t *testing.T) {
	j := rankedJournal(t)
	ranked, stale, err := rankPending(j, nil)
	if err != nil || stale != 0 {
		t.Fatalf("rank = %v, stale %d", err, stale)
	}
	var got []string
	for _, x := range ranked {
		got = append(got, x.kind.name+":"+x.reason())
	}
	want := []string{
		"merge:settles which organization is which, so the proposals about either are decided once; score 0.60",
		"scope_expansion:brings in 3 assets; score 0.70",
		"relation:score 0.90",
		"relation:score 0.40",
		"name_kind:has no score: a judgment call",
		"merge:applied when the enumeration ends, unless it is decided sooner",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("ranked:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// the explorer is given the same order, and the reasons in plain words
	want = []string{
		"merge:Best decided first: it settles which record is which organization. The evidence is fair (60 of 100).",
		"scope_expansion:Brings in 3 more assets. The evidence is fair (70 of 100).",
		"relation:The evidence is strong (90 of 100).",
		"relation:The evidence is weak (40 of 100).",
		"name_kind:",
		"merge:Amass decides it when the enumeration ends, unless you do first.",
	}
	recs, err := PendingRecords(j, nil)
	if err != nil || len(recs) != len(want) {
		t.Fatalf("records = %+v, %v", recs, err)
	}
	for i, r := range recs {
		if r.Kind+":"+r.Reason != want[i] {
			t.Errorf("record %d = %s:%s, want %s", i, r.Kind, r.Reason, want[i])
		}
	}
}

// The text listing numbers the proposals, says why each ranks where it
// does, and says how to decide it; a name proposal's approval says -as.
func TestPendingListingSaysWhatToDoNext(t *testing.T) {
	j := rankedJournal(t)
	var out bytes.Buffer
	if err := listReviewProposals(context.Background(), nil, j, "text", true, &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"5 proposal(s) awaiting review, and 1 merge(s) the enumeration applies when it ends:",
		"Most pressing first:",
		"1. merge · settles which organization is which",
		"   decide: amass review approve dup-acme, or amass review reject dup-acme",
		"2. scope_expansion · brings in 3 assets",
		"-as person (or organization)",
		"6. merge · applied when the enumeration ends",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("listing lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "dup-done") {
		t.Errorf("a decided proposal is listed:\n%s", text)
	}
	if strings.Index(text, "1. merge") > strings.Index(text, "2. scope_expansion") {
		t.Errorf("out of order:\n%s", text)
	}

	// without -pending, every proposal is listed, the decided one too
	out.Reset()
	if err := listReviewProposals(context.Background(), nil, j, "text", false, &out); err != nil ||
		!strings.Contains(out.String(), "dup-done") {
		t.Errorf("full listing (%v):\n%s", err, out.String())
	}
}

// The JSON listing carries each proposal's place, kind, reason and text,
// and how many it hid.
func TestPendingListingAsJSON(t *testing.T) {
	j := rankedJournal(t)
	var out bytes.Buffer
	if err := listReviewProposals(context.Background(), nil, j, "json", true, &out); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Proposals []rankedEntry `json:"proposals"`
		Hidden    int           `json:"hidden"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("%v:\n%s", err, out.String())
	}
	if len(got.Proposals) != 6 || got.Proposals[0].Rank != 1 || got.Proposals[0].ID != "dup-acme" ||
		got.Proposals[0].Text == "" || got.Proposals[5].ID != "dup-run" || got.Hidden != 0 {
		t.Errorf("json = %+v", got)
	}
}

// missingReader stores every asset but those it names; for the rest it
// fails as a database that cannot be reached does.
type missingReader map[string]bool

func (m missingReader) GetAsset(_ context.Context, id string) (graph.Asset, error) {
	switch {
	case m[id]:
		return graph.Asset{}, errors.New("sql: no rows in result set")
	case id == "org-3":
		return graph.Asset{}, errors.New("connection refused")
	}
	return graph.Asset{ID: id}, nil
}

// A proposal whose asset is no longer stored is hidden and counted; one
// whose asset cannot be read for another reason stays listed.
func TestPendingListingHidesWhatIsGone(t *testing.T) {
	j := rankedJournal(t)
	var out bytes.Buffer
	if err := listReviewProposals(context.Background(), missingReader{"org-4": true}, j, "text", true,
		&out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if strings.Contains(text, "dup-acme") || !strings.Contains(text, "1 older proposal(s) are hidden") ||
		!strings.Contains(text, "Acme Arts") {
		t.Errorf("listing:\n%s", text)
	}
}
