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

// fakeAssets describes the assets 1 through 4 and none other.
func fakeAssets(id string) []string {
	switch id {
	case "1", "2", "3", "4":
		return []string{"Organization org" + id + " [" + id + "]", "--member_of--> Organization parent [9]",
			"recorded by: ROR"}
	}
	return nil
}

// One proposal is shown with its evidence, the assets it is about as the
// database holds them, and what approving and declining it do.
func TestProposalDetailText(t *testing.T) {
	j := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	if _, err := j.SubmitDuplicates([]review.DuplicateProposal{
		{ID: "dup-a", Survivor: "acme university", SurvivorID: "1", Duplicate: "acme college", DuplicateID: "2",
			Score: 0.35, Decision: "propose", Signals: []string{"shared website acme.example"}},
		{ID: "dup-b", Survivor: "example college", SurvivorID: "3", Duplicate: "example inc", DuplicateID: "4",
			Score: 0.6, Decision: "propose"},
	}); err != nil {
		t.Fatal(err)
	}

	d, err := ProposalDetailText(j, "dup-a", fakeAssets)
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != "merge" || d.Status != review.ProposalPending {
		t.Errorf("kind %q, status %q", d.Kind, d.Status)
	}
	for _, want := range []string{"dup-a", "merge acme college [2] into acme university [1]",
		"shared website acme.example", "What the database holds", "Organization org1 [1]",
		"Organization org2 [2]", "--member_of--> Organization parent [9]", "recorded by: ROR"} {
		if !strings.Contains(d.Text, want) {
			t.Errorf("detail lacks %q:\n%s", want, d.Text)
		}
	}
	if strings.Contains(d.Text, "example inc") {
		t.Errorf("detail shows another proposal:\n%s", d.Text)
	}

	// without a way to read the assets, the proposal alone
	if d, err := ProposalDetailText(j, "dup-a", nil); err != nil || strings.Contains(d.Text, "What the database") {
		t.Errorf("detail without assets (%v):\n%s", err, d.Text)
	}
	if _, err := ProposalDetailText(j, "dup-z", fakeAssets); err == nil {
		t.Error("an unknown proposal has a detail")
	}

	approve, decline := ApprovalEffect(d.Kind, false, "")
	if !strings.Contains(approve, "duplicate is deleted") || !strings.Contains(approve, "same institution") ||
		!strings.Contains(decline, "nothing is written") {
		t.Errorf("effects: %q, %q", approve, decline)
	}
	if approve, _ := ApprovalEffect(d.Kind, true, ""); strings.Contains(approve, "same institution") {
		t.Errorf("approving only this merge: %q", approve)
	}
}

// A name proposal is shown with the pending proposals of the same name in
// the same field, which are decided with it, and their records.
func TestProposalDetailNameGroup(t *testing.T) {
	j := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	var ps []review.NameKindProposal
	for _, rec := range []string{"1", "3"} {
		ps = append(ps, review.NameKindProposal{ID: review.NameKindProposalID(rec, "person", "Helpdesk"),
			RecordID: rec, RecordType: "ContactRecord", Label: "person", Name: "Helpdesk",
			Reasons: []string{"office word"}})
	}
	ps = append(ps, review.NameKindProposal{ID: review.NameKindProposalID("2", "person", "Jane Doe"),
		RecordID: "2", RecordType: "ContactRecord", Label: "person", Name: "Jane Doe"})
	if _, err := j.SubmitNameKinds(ps); err != nil {
		t.Fatal(err)
	}

	d, err := ProposalDetailText(j, ps[1].ID, fakeAssets)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(d.Text, ps[1].ID) || !strings.Contains(d.Text, "and 1 more, decided with it") ||
		!strings.Contains(d.Text, "Organization org1 [1]") || !strings.Contains(d.Text, "Organization org3 [3]") ||
		strings.Contains(d.Text, "Jane Doe") || strings.Contains(d.Text, "org2") {
		t.Errorf("detail:\n%s", d.Text)
	}

	approve, decline := ApprovalEffect(d.Kind, false, review.NameKindOrganization)
	if !strings.Contains(approve, "as an organization") || !strings.Contains(approve, "every record listed with it") ||
		!strings.Contains(decline, "for every record listed with it") {
		t.Errorf("effects: %q, %q", approve, decline)
	}
}
