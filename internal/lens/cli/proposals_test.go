// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
)

type fakeOwnershipWriter struct {
	writes     []lens.ProposedEdge
	confidence int
}

func (f *fakeOwnershipWriter) ApplyOwnership(_ context.Context, e lens.ProposedEdge, confidence int) (string, bool, error) {
	f.writes = append(f.writes, e)
	f.confidence = confidence
	return "77", false, nil
}

func journalWithProposal(t *testing.T) (*review.Journal, review.OwnershipProposal) {
	t.Helper()

	edge := lens.ProposedEdge{FromID: "1", FromType: "ContactRecord", From: "https://rdap.example/alumni",
		Label: "organization", RelationType: "SimpleRelation", ToID: "2", ToType: "Organization",
		To: "Synthetic University"}
	p := review.OwnershipProposal{ID: review.ProposalID(edge), Owner: "Synthetic University", OwnerID: "2",
		Asset: edge.From, AssetID: "1", AssetType: "ContactRecord", Edge: edge, Score: 0.9,
		Decision: lens.GapPropose, Signals: []string{"identity via phone"}}
	path := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	if _, err := path.SubmitOwnership([]review.OwnershipProposal{p}); err != nil {
		t.Fatal(err)
	}

	return path, p
}

func TestApproveWritesOnceWithScoreAsConfidence(t *testing.T) {
	path, p := journalWithProposal(t)
	w := &fakeOwnershipWriter{}
	var out bytes.Buffer
	if err := approveProposal(context.Background(), w, path, p.ID, "", &out); err == nil {
		t.Error("approve without a reviewer was accepted")
	}
	if err := approveProposal(context.Background(), w, path, p.ID, "jeff", &out); err != nil {
		t.Fatal(err)
	}
	if len(w.writes) != 1 || w.writes[0] != p.Edge || w.confidence != 90 {
		t.Errorf("writes = %+v at confidence %d", w.writes, w.confidence)
	}
	if !strings.Contains(out.String(), "Wrote edge 77") {
		t.Errorf("output = %q", out.String())
	}
	if err := approveProposal(context.Background(), w, path, p.ID, "jeff", &out); err == nil || len(w.writes) != 1 {
		t.Error("an applied proposal was written again")
	}

	out.Reset()
	if err := listProposals(path, "json", false, &out); err != nil || !strings.Contains(out.String(), "applied by jeff") {
		t.Errorf("listing = %q, %v", out.String(), err)
	}
}

func TestRejectWritesNothing(t *testing.T) {
	path, p := journalWithProposal(t)
	var out bytes.Buffer
	if err := rejectProposal(path, p.ID, "jeff", &out); err != nil {
		t.Fatal(err)
	}

	w := &fakeOwnershipWriter{}
	if err := approveProposal(context.Background(), w, path, p.ID, "jeff", &out); err == nil || len(w.writes) != 0 {
		t.Error("a rejected proposal was approved")
	}
}

type fakeRetractor struct {
	edges []string
}

func (f *fakeRetractor) RetractOwnership(_ context.Context, edgeID string) (bool, error) {
	f.edges = append(f.edges, edgeID)
	return true, nil
}

func TestRetractRemovesAppliedEdgeAndBlocksRewrites(t *testing.T) {
	path, p := journalWithProposal(t)
	var out bytes.Buffer
	r := &fakeRetractor{}
	if err := retractProposal(context.Background(), r, path, p.ID, "jeff", &out); err == nil {
		t.Error("a pending proposal was retracted")
	}
	if err := approveProposal(context.Background(), &fakeOwnershipWriter{}, path, p.ID, "jeff", &out); err != nil {
		t.Fatal(err)
	}
	if err := retractProposal(context.Background(), r, path, p.ID, "jeff", &out); err != nil {
		t.Fatal(err)
	}
	if len(r.edges) != 1 || r.edges[0] != "77" {
		t.Errorf("retracted edges = %v", r.edges)
	}

	state, err := path.OwnershipState()
	if err != nil || state[p.ID].Status != review.ProposalRetracted {
		t.Errorf("status = %+v, %v", state[p.ID], err)
	}
}

// A trained model's rejection can be approved by a person, or retracted to
// put the proposal back for review; a person's rejection is final.
func TestModelRejectionIsUndone(t *testing.T) {
	path, p := journalWithProposal(t)
	if err := path.RecordOwnership(review.OwnershipOutcome{ProposalID: p.ID, Status: review.ProposalRejected,
		Reviewer: review.ClassifierReviewer("own-1")}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := retractProposal(context.Background(), &fakeRetractor{}, path, p.ID, "jeff", &out); err != nil ||
		!strings.Contains(out.String(), "waits for review again") {
		t.Fatalf("retract = %q, %v", out.String(), err)
	}
	state, _ := path.OwnershipState()
	if e := state[p.ID]; e.Status != review.ProposalPending || e.Outcome.Reviewer != "jeff" || review.Redecidable(e) {
		t.Fatalf("entry = %+v", e)
	}

	if err := path.RecordOwnership(review.OwnershipOutcome{ProposalID: p.ID, Status: review.ProposalRejected,
		Reviewer: review.ClassifierReviewer("own-1")}); err != nil {
		t.Fatal(err)
	}
	w := &fakeOwnershipWriter{}
	if err := approveProposal(context.Background(), w, path, p.ID, "jeff", &out); err != nil || len(w.writes) != 1 {
		t.Fatalf("approving the model's rejection: %v, writes %v", err, w.writes)
	}

	path2, p2 := journalWithProposal(t)
	if err := rejectProposal(path2, p2.ID, "jeff", &out); err != nil {
		t.Fatal(err)
	}
	if err := approveProposal(context.Background(), w, path2, p2.ID, "jeff", &out); err == nil {
		t.Error("a person's rejection was approved")
	}
}

// Retracting a judge's rejection of a username lead puts it back for
// review.
func TestAccountRejectionIsRetracted(t *testing.T) {
	j := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	p := review.AccountProposal{ID: review.AccountProposalID("org-1", "Mastodon", "owasp"), Owner: "OWASP",
		OwnerID: "org-1", Platform: "Mastodon", Handle: "owasp", AccountID: "acct-9", Status: review.ProposalPending}
	if _, err := j.SubmitAccounts([]review.AccountProposal{p}); err != nil {
		t.Fatal(err)
	}
	if err := j.RecordAccount(review.AccountOutcome{ProposalID: p.ID, Status: review.ProposalRejected,
		Reviewer: review.DeciderReviewer("model test")}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := retractAccount(context.Background(), nil, j, p.ID, "jeff", &out); err != nil ||
		!strings.Contains(out.String(), "waits for review again") {
		t.Fatalf("retract = %q, %v", out.String(), err)
	}
	if status, by, _ := j.AccountDecision(p.ID); status != review.ProposalPending || by != "jeff" {
		t.Errorf("decision = %q by %q", status, by)
	}
}

func TestPendingProposalsListsOnlyAwaitingDecision(t *testing.T) {
	path, p := journalWithProposal(t)

	var out bytes.Buffer
	if err := pendingProposalsLive(path, nil, ProposalPage{}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "awaiting review") || !strings.Contains(out.String(), p.Owner) {
		t.Errorf("pending listing omits the proposed item: %q", out.String())
	}

	// Once decided, the proposal must drop out of the pending view.
	if err := rejectProposal(path, p.ID, "jeff", &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := pendingProposalsLive(path, nil, ProposalPage{}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "No proposals are awaiting review") {
		t.Errorf("a decided proposal still shows as pending: %q", out.String())
	}
}

func TestPendingProposalsSummaryCountsByKind(t *testing.T) {
	path, p := journalWithProposal(t)

	s, err := PendingProposalsSummary(path)
	if err != nil {
		t.Fatal(err)
	}
	if s.Ownership != 1 || s.Total != 1 {
		t.Errorf("summary = %+v, want one pending ownership proposal", s)
	}

	line := s.Line()
	for _, want := range []string{"1 proposal(s) awaiting review", "1 ownership relationship",
		"amass review proposals"} {
		if !strings.Contains(line, want) {
			t.Errorf("summary line %q omits %q", line, want)
		}
	}

	// A decided proposal leaves nothing pending, so the summary is empty and
	// its line says nothing for a caller to print.
	if err := rejectProposal(path, p.ID, "jeff", &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	s, err = PendingProposalsSummary(path)
	if err != nil {
		t.Fatal(err)
	}
	if s.Total != 0 {
		t.Errorf("summary = %+v, want nothing pending after a decision", s)
	}
	if s.Line() != "" {
		t.Errorf("empty summary still produced a line: %q", s.Line())
	}
}

func TestSignalsExplainEachRule(t *testing.T) {
	var out bytes.Buffer
	if err := listSignals("json", false, &out); err != nil {
		t.Fatal(err)
	}
	for _, s := range lens.OwnershipSignals() {
		if !strings.Contains(out.String(), s.Title+" ("+s.ID+")") || !strings.Contains(out.String(), s.Rationale) {
			t.Errorf("text listing lacks %s or its rationale", s.ID)
		}
	}

	out.Reset()
	if err := listSignals("markdown", true, &out); err != nil || out.String() != lens.SignalsMarkdown() {
		t.Errorf("markdown listing differs from SIGNALS.md source: %v", err)
	}
	if err := listSignals("mermaid", true, &out); err == nil {
		t.Error("an unsupported format was accepted")
	}
}

// A run reports the proposals it raised, not the journal's backlog: one
// recorded before the run started is not counted, and a record without a time
// counts only when everything is asked for.
func TestPendingProposalsSinceScopesToARun(t *testing.T) {
	path, _ := journalWithProposal(t) // recorded without a time (a legacy record)

	before := time.Now().UTC().Add(-time.Hour)
	runStart := time.Now().UTC()
	mk := func(from string, at time.Time) review.OwnershipProposal {
		edge := lens.ProposedEdge{FromID: from, FromType: "ContactRecord", From: "https://rdap.example/" + from,
			Label: "organization", RelationType: "SimpleRelation", ToID: "2", ToType: "Organization",
			To: "Synthetic University"}
		return review.OwnershipProposal{ID: review.ProposalID(edge), Owner: "Synthetic University", OwnerID: "2",
			Asset: edge.From, AssetID: from, AssetType: "ContactRecord", Edge: edge, Score: 0.9,
			Decision: lens.GapPropose, CreatedAt: at}
	}
	if _, err := path.SubmitOwnership([]review.OwnershipProposal{
		mk("10", before), mk("11", runStart.Add(time.Minute))}); err != nil {
		t.Fatal(err)
	}

	all, err := PendingProposalsSince(path, time.Time{})
	if err != nil || all.Ownership != 3 {
		t.Errorf("all pending = %+v, %v; want 3", all, err)
	}
	run, err := PendingProposalsSince(path, runStart)
	if err != nil || run.Ownership != 1 || run.Total != 1 {
		t.Errorf("pending during the run = %+v, %v; want 1", run, err)
	}
}

// A proposal whose asset is no longer stored (the database was reset since)
// is hidden from the live listings with a count; without a check it is shown.
func TestLiveListingsHideProposalsForMissingAssets(t *testing.T) {
	path, p := journalWithProposal(t) // its contact record is entity "1"
	gone := func(id string) bool { return id != "1" }

	text, err := PendingProposalsTextLive(path, gone, ProposalPage{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, p.ID) || !strings.Contains(text, "1 older proposal(s) are hidden") ||
		!strings.Contains(text, "No proposals are awaiting review") {
		t.Errorf("live pending listing:\n%s", text)
	}

	all, err := PendingProposalsText(path)
	if err != nil || !strings.Contains(all, p.ID) || strings.Contains(all, "hidden") {
		t.Errorf("unchecked pending listing:\n%s (%v)", all, err)
	}

	// Once the AI applies it, the applied listing hides it too.
	if err := approveProposal(context.Background(), &fakeOwnershipWriter{}, path, p.ID, review.AutomaticReviewer,
		&bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	applied, err := AppliedProposalsTextLive(path, gone, ProposalPage{})
	if err != nil || strings.Contains(applied, p.ID) {
		t.Errorf("live applied listing:\n%s (%v)", applied, err)
	}
	if applied, err := AppliedProposalsTextLive(path, nil, ProposalPage{}); err != nil || !strings.Contains(applied, p.ID) {
		t.Errorf("unchecked applied listing:\n%s (%v)", applied, err)
	}
}

// A page keeps the proposals of one origin, shows a few at a time with where
// each came from, and counts what it leaves out.
func TestPendingProposalsPage(t *testing.T) {
	j := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	day := func(d int) time.Time { return time.Date(2026, time.December, d, 0, 0, 0, 0, time.UTC) }
	for i, at := range []time.Time{day(1), day(1), day(1), day(5)} {
		if err := j.RecordScopeExpansion(review.ScopeExpansion{OrgID: fmt.Sprintf("org-%d", i), Org: "Acme",
			Asset: fmt.Sprintf("acme%d.example", i), Status: review.ProposalPending, At: at}); err != nil {
			t.Fatal(err)
		}
	}

	page := ProposalPage{What: "enumerations of acme.example", Limit: 2,
		Keep:   func(at time.Time) bool { return at.Before(day(3)) },
		Origin: func(time.Time) string { return "enumeration of acme.example (r1)" }}
	text, err := PendingProposalsTextLive(j, nil, page)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"3 proposal(s) from enumerations of acme.example awaiting review",
		"raised during: enumeration of acme.example (r1)", "Shown: 1 to 2 of 3. For the next, offset 2.",
		"1 other proposal(s) await review"} {
		if !strings.Contains(text, want) {
			t.Errorf("first page lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "\n3. ") || strings.Contains(text, "acme3.example") {
		t.Errorf("the first page shows too much:\n%s", text)
	}

	page.Offset = 2
	if text, err = PendingProposalsTextLive(j, nil, page); err != nil || !strings.Contains(text, "\n3. ") ||
		strings.Contains(text, "\n1. ") || !strings.Contains(text, "Shown: 3 to 3 of 3.") {
		t.Errorf("second page (%v):\n%s", err, text)
	}
}
