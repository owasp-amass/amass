// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v6/internal/review"
)

// A person can undo a scope expansion the model or the rules applied, and no
// later run widens its scope to that domain again.
func TestRetractScopeExpansion(t *testing.T) {
	path := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	j := path
	if err := j.RecordScopeExpansion(review.ScopeExpansion{OrgID: "org-1", Org: "Acme", Asset: "acme-arts.org",
		Status: review.ProposalApplied, Reviewer: "amass-ai (model ollama/qwen3:30b)"}); err != nil {
		t.Fatal(err)
	}
	id := review.ScopeExpansionID("org-1", "", "acme-arts.org")

	text, err := Decide(context.Background(), oamrepo.Adapter{}, path, Choice{Decision: DecisionRetract, ID: id, Reviewer: "jeff"})
	if err != nil || !strings.Contains(text, "acme-arts.org") {
		t.Fatalf("Decide = %q, %v", text, err)
	}
	if r, _ := j.DeclinedScopeExpansions(); !r[id] {
		t.Error("the retraction was not recorded as a person's")
	}

	if _, err := Decide(context.Background(), oamrepo.Adapter{}, path, Choice{Decision: DecisionRetract, ID: id, Reviewer: "jeff"}); err == nil ||
		!strings.Contains(err.Error(), "not applied") {
		t.Errorf("retracting twice: %v", err)
	}
}

// Retracting the main model's automatic rejection puts the expansion back
// for review, where a person can approve it.
func TestRetractAutomaticScopeRejection(t *testing.T) {
	j := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	if err := j.RecordScopeExpansion(review.ScopeExpansion{OrgID: "org-1", Org: "Acme", Asset: "acme-arts.org",
		Status: review.ProposalRejected, Reviewer: "amass-ai (model ollama/qwen3:30b)", DecidedConfidence: 93,
		Advice: &review.ScopeAdvice{Model: "model ollama/qwen3:30b", Decision: review.ScopeAdviceReject,
			Confidence: 93}}); err != nil {
		t.Fatal(err)
	}
	id := review.ScopeExpansionID("org-1", "", "acme-arts.org")

	text, err := Decide(context.Background(), oamrepo.Adapter{}, j, Choice{Decision: DecisionRetract, ID: id, Reviewer: "jeff"})
	if err != nil || !strings.Contains(text, "waits for review") {
		t.Fatalf("Decide = %q, %v", text, err)
	}
	if held, _ := j.HeldScopeExpansions(); !held[id] {
		t.Error("the expansion is not held for review")
	}
	if pending, _ := j.PendingScopeExpansions(); len(pending) != 1 || pending[0].Advice == nil {
		t.Errorf("pending = %+v", pending)
	}
	if text, err = Decide(context.Background(), oamrepo.Adapter{}, j, Choice{Decision: DecisionApprove, ID: id, Reviewer: "jeff"}); err != nil ||
		!strings.Contains(text, "Approved") {
		t.Fatalf("approve = %q, %v", text, err)
	}
}

// A person approves or rejects a pending scope expansion, and pending ones are
// listed for review.
func TestDecidePendingScopeExpansion(t *testing.T) {
	path := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	j := path
	for _, asset := range []string{"acme-arts.org", "acme-shop.com"} {
		if err := j.RecordScopeExpansion(review.ScopeExpansion{OrgID: "org-1", Org: "Acme", Asset: asset,
			Confidence: 55, Signals: []string{"same favicon"}, Status: review.ProposalPending}); err != nil {
			t.Fatal(err)
		}
	}
	arts := review.ScopeExpansionID("org-1", "", "acme-arts.org")
	shop := review.ScopeExpansionID("org-1", "", "acme-shop.com")

	text, err := PendingProposalsText(path)
	if err != nil || !strings.Contains(text, "1. scope_expansion · ") || !strings.Contains(text, "acme-shop.com") {
		t.Fatalf("pending = %q, %v", text, err)
	}
	if s, _ := PendingProposalsSummary(path); s.Expansions != 2 || s.Total != 2 {
		t.Errorf("summary = %+v", s)
	}

	if text, err = Decide(context.Background(), oamrepo.Adapter{}, path, Choice{Decision: DecisionApprove, ID: arts, Reviewer: "jeff"}); err != nil ||
		!strings.Contains(text, "Approved") {
		t.Fatalf("approve = %q, %v", text, err)
	}
	if text, err = Decide(context.Background(), oamrepo.Adapter{}, path, Choice{Decision: DecisionReject, ID: shop, Reviewer: "jeff"}); err != nil ||
		!strings.Contains(text, "Rejected") {
		t.Fatalf("reject = %q, %v", text, err)
	}

	if approved, _ := j.ApprovedScopeExpansions(); len(approved) != 1 {
		t.Errorf("approved = %v", approved)
	}
	if declined, _ := j.DeclinedScopeExpansions(); !declined[shop] {
		t.Errorf("declined = %v", declined)
	}
	if text, _ = PendingProposalsText(path); !strings.Contains(text, "No proposals are awaiting review") {
		t.Errorf("still pending:\n%s", text)
	}
}

// The AI's automatic rejections are counted, listed and announced with what
// it applied, so they can be undone.
func TestAutomaticRejectionsAreReported(t *testing.T) {
	j := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	start, err := DecisionsSince(j, "0")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []review.ScopeExpansion{
		{OrgID: "org-1", Org: "Acme", Asset: "acme-arts.org", Status: review.ProposalRejected,
			Reviewer: "amass-ai (model ollama/qwen3:30b)", DecidedConfidence: 93},
		{OrgID: "org-1", Org: "Acme", Asset: "acme-shop.com", Status: review.ProposalApplied,
			Reviewer: "amass-ai (classifier h-1)", DecidedConfidence: 91},
		{OrgID: "org-1", Org: "Acme", Asset: "acme.net", Status: review.ProposalRejected, Reviewer: "jeff"},
	} {
		if err := j.RecordScopeExpansion(e); err != nil {
			t.Fatal(err)
		}
	}
	arts := review.ScopeExpansionID("org-1", "", "acme-arts.org")

	s, err := AppliedByAISummary(j, time.Time{}, nil)
	if err != nil || s.ScopeExpansions != 1 || s.Rejected == nil || s.Rejected.ScopeExpansions != 1 ||
		s.Rejected.Total != 1 || s.Empty() {
		t.Fatalf("summary = %+v, %v", s, err)
	}
	if line := s.Line(); !strings.Contains(line, "1 change(s) the AI made automatically: 1 scope expansion") ||
		!strings.Contains(line, "1 proposal(s) it rejected automatically: 1 scope expansion") {
		t.Errorf("line = %q", line)
	}

	var out bytes.Buffer
	if err := listApplied(j, "text", &out); err != nil || !strings.Contains(out.String(), arts) ||
		!strings.Contains(out.String(), "rejected by amass-ai (model ollama/qwen3:30b)") ||
		strings.Contains(out.String(), "acme.net") {
		t.Errorf("listing = %q, %v", out.String(), err)
	}

	ch, err := DecisionsSince(j, start.Cursor)
	if err != nil {
		t.Fatal(err)
	}
	var rejected int
	for _, d := range ch.Items {
		if d.Status == DecisionRejected {
			rejected++
			if d.ID != arts {
				t.Errorf("announced %s as rejected", d.ID)
			}
		}
	}
	if rejected != 1 {
		t.Errorf("items = %+v", ch.Items)
	}
}
