// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ai

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/review"
)

var (
	ownLead = AccountRelevanceFeatures("Mastodon", "organization", []string{"name", "organization", "location",
		"website"}, 2, []string{AnchorName, AnchorAddress})
	strangersLead = AccountRelevanceFeatures("Mastodon", "organization", []string{"bio"}, 0,
		[]string{AnchorDomain})
)

// leadsDecided records n lead proposals and people's decisions on them:
// approvals of leads that share the organization's name and address, and
// rejections of leads that share only a domain's word.
func leadsDecided(t *testing.T, j *review.Journal, n int) {
	t.Helper()
	for i := range n {
		f, status := strangersLead, review.ProposalRejected
		if i%2 == 0 {
			f, status = ownLead, review.ProposalApplied
		}
		p := review.AccountProposal{ID: review.AccountProposalID("org-1", "Mastodon", fmt.Sprintf("h%d", i)),
			Owner: "Utica Products", OwnerID: "org-1", Platform: "Mastodon", Handle: fmt.Sprintf("h%d", i),
			AccountID: fmt.Sprintf("a%d", i), Status: review.ProposalPending, Features: f}
		if _, err := j.SubmitAccounts([]review.AccountProposal{p}); err != nil {
			t.Fatal(err)
		}
		if err := j.RecordAccount(review.AccountOutcome{ProposalID: p.ID, Status: status, Reviewer: "jeff"}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAccountRelevanceFeatures(t *testing.T) {
	for _, k := range []string{"platform:mastodon", "seed:organization", "part:location", "shared:name",
		"shared:address"} {
		if ownLead[k] != 1 {
			t.Errorf("%s missing: %v", k, ownLead)
		}
	}
	if ownLead["shared_kinds"] <= strangersLead["shared_kinds"] || ownLead["links"] != 0.4 {
		t.Errorf("counts: %v / %v", ownLead, strangersLead)
	}
}

// People's approvals are positive and their rejections negative; the main
// model's confident judgments on leads still waiting teach, and nobody's
// decision without features, or an automatic one, is a label.
func TestAccountRelevanceExamples(t *testing.T) {
	j := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	leadsDecided(t, j, 4)
	waiting := []review.AccountProposal{
		{ID: "acct-m1", OwnerID: "org-1", Handle: "m1", AccountID: "m1", Features: ownLead,
			ModelRelevance: et.AccountRelevant, ModelBy: "model test", ModelConfidence: 95},
		{ID: "acct-m2", OwnerID: "org-1", Handle: "m2", AccountID: "m2", Features: ownLead,
			ModelRelevance: et.AccountRelevant, ModelBy: "model test", ModelConfidence: 60},
		{ID: "acct-m3", OwnerID: "org-1", Handle: "m3", AccountID: "m3", Features: ownLead,
			ModelRelevance: et.AccountRelevant, ModelBy: "classifier x", ModelConfidence: 99},
		{ID: "acct-m4", OwnerID: "org-1", Handle: "m4", AccountID: "m4"},
	}
	if _, err := j.SubmitAccounts(waiting); err != nil {
		t.Fatal(err)
	}
	if err := j.RecordAccount(review.AccountOutcome{ProposalID: "acct-m4", Status: review.ProposalRejected,
		Reviewer: "jeff"}); err != nil {
		t.Fatal(err)
	}

	rows, _, err := accountRelevanceExamples(j)
	if err != nil || len(rows) != 4 {
		t.Fatalf("people's rows = %d, %v", len(rows), err)
	}
	pos := 0
	for _, r := range rows {
		if r.Label == labelPositive {
			pos++
		}
	}
	if pos != 2 {
		t.Errorf("%d positive rows, want 2", pos)
	}
	model, err := accountRelevanceModelExamples(j)
	if err != nil || len(model) != 1 || model[0].GroupID != "acct-m1" {
		t.Errorf("model rows = %+v, %v", model, err)
	}
}

// A trained classifier answers first, as advice unless it may apply; while
// it may only advise and there is a main model, the model decides.
func TestAccountRelevanceDecider(t *testing.T) {
	j := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	leadsDecided(t, j, 60)
	m, _, err := AccountRelevanceKind.TrainFromJournal(j, "leads-test")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	own := &et.AccountRelevanceQuestion{Handle: "x", Features: ownLead, Evidence: []string{"x"}}
	stranger := &et.AccountRelevanceQuestion{Handle: "y", Features: strangersLead, Evidence: []string{"y"}}

	alone := &AccountRelevanceDecider{Classifier: m}
	a, err := alone.Decide(ctx, own)
	if err != nil || a.Relevance != et.AccountRelevant || !a.AdviceOnly || a.DecidedBy != "classifier leads-test" {
		t.Errorf("classifier alone, own lead: %+v, %v", a, err)
	}
	if a, err = alone.Decide(ctx, stranger); err != nil || a.Relevance != et.AccountUnrelated {
		t.Errorf("classifier alone, stranger's lead: %+v, %v", a, err)
	}

	model := &replyModel{reply: `{"relevance":"unrelated","confidence":0.95,"reason":"r","cites":[1]}`}
	advising := &AccountRelevanceDecider{Classifier: m,
		Model: &AccountRelevanceModel{Model: model, ModelID: "test"}}
	if a, err = advising.Decide(ctx, own); err != nil || model.calls != 1 || a.Relevance != et.AccountUnrelated {
		t.Errorf("advising classifier with a model: %+v, %v, %d calls", a, err, model.calls)
	}

	applying := &AccountRelevanceDecider{Classifier: m, Applies: true,
		Model: &AccountRelevanceModel{Model: model, ModelID: "test"}}
	if a, err = applying.Decide(ctx, own); err != nil || a.AdviceOnly || a.Relevance != et.AccountRelevant ||
		model.calls != 1 {
		t.Errorf("applying classifier: %+v, %v, %d calls", a, err, model.calls)
	}
}
