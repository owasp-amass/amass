// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v6/internal/lens"
	"github.com/owasp-amass/amass/v6/internal/review"
	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// fitWorld is a database with a university and two more organizations, and
// a journal that asks whether the first of those is the university.
type fitWorld struct {
	*testing.T
	g   oamrepo.Adapter
	j   *review.Journal
	ids map[string]string
	ask string
}

func newFitWorld(t *testing.T) fitWorld {
	t.Helper()
	repo, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "fit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	w := fitWorld{T: t, g: oamrepo.Adapter{Repo: repo}, ids: map[string]string{},
		j: &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}}
	for _, name := range []string{"Utica University", "Welcome Desk", "Campus Library"} {
		e, err := repo.CreateAsset(t.Context(), &oamorg.Organization{ID: "id-" + name, Name: name})
		if err != nil {
			t.Fatal(err)
		}
		w.ids[name] = e.ID
	}
	w.ask = "dup-00000000000000aa"
	if _, err := w.j.SubmitDuplicates([]review.DuplicateProposal{{ID: w.ask, Survivor: "Utica University",
		SurvivorID: w.ids["Utica University"], Duplicate: "Welcome Desk", DuplicateID: w.ids["Welcome Desk"], Score: 0.4,
		Decision: lens.GapReview, SignalIDs: []string{"shared_official_website"}, Signals: []string{"Same website"}}}); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w fitWorld) decide(decision, id, as string) string {
	w.Helper()
	text, err := Decide(w.Context(), w.g, w.j, Choice{Decision: decision, ID: id, As: as, Reviewer: "jeff"})
	if err != nil {
		w.Fatalf("%s %s as %q: %v", decision, id, as, err)
	}
	return text
}

// related are the relations from one organization to another.
func (w fitWorld) related(from, to string) []string {
	w.Helper()
	edges, err := w.g.Edges(w.Context(), w.ids[from], "out", "", time.Time{})
	if err != nil {
		w.Fatal(err)
	}
	var out []string
	for _, e := range edges {
		if e.ToID == w.ids[to] {
			out = append(out, e.Label)
		}
	}
	return out
}

// A merge question answered as a part, a subsidiary or an affiliate records
// that relation instead, the way round it was answered, and it can be taken
// back.
func TestMergeQuestionAnsweredOtherwise(t *testing.T) {
	for as, want := range map[lens.Fit]struct{ from, to, label string }{
		lens.FitPart:          {"Utica University", "Welcome Desk", "org_unit"},
		lens.FitHasPart:       {"Welcome Desk", "Utica University", "org_unit"},
		lens.FitSubsidiary:    {"Utica University", "Welcome Desk", "subsidiary"},
		lens.FitHasSubsidiary: {"Welcome Desk", "Utica University", "subsidiary"},
		lens.FitAffiliate:     {"Utica University", "Welcome Desk", "affiliate"},
	} {
		w := newFitWorld(t)
		text := w.decide(DecisionApprove, w.ask, string(as))
		if got := w.related(want.from, want.to); len(got) != 1 || got[0] != want.label {
			t.Errorf("%s recorded %q", as, got)
		}
		state, _ := w.j.DuplicateState()
		e := state[w.ask]
		if e.Status != review.ProposalRejected || e.Outcome.As != string(as) || !strings.Contains(text, e.Outcome.Instead) {
			t.Errorf("%s: the merge is %s, %+v, and the text %q", as, e.Status, e.Outcome, text)
		}
		w.decide(DecisionRetract, e.Outcome.Instead, "")
		if got := w.related(want.from, want.to); len(got) != 0 {
			t.Errorf("%s taken back leaves %q", as, got)
		}
	}
}

// The question answered as it was asked merges, and one about a department
// can be answered that they are the same.
func TestSameOrganizationAnswers(t *testing.T) {
	w := newFitWorld(t)
	w.decide(DecisionApprove, w.ask, "same")
	if _, err := w.g.GetAsset(w.Context(), w.ids["Welcome Desk"]); err == nil {
		t.Error("the merged record is still stored")
	}

	unit := lens.ProposedEdge{FromID: w.ids["Utica University"], From: "Utica University", FromType: "Organization",
		Label: "org_unit", RelationType: "SimpleRelation", ToID: w.ids["Campus Library"], To: "Campus Library",
		ToType: "Organization"}
	if _, err := w.j.SubmitOwnership([]review.OwnershipProposal{{ID: review.ProposalID(unit), Kind: "org_unit",
		Owner: unit.From, OwnerID: unit.FromID, Asset: unit.To, AssetID: unit.ToID, AssetType: "Organization",
		Edge: unit}}); err != nil {
		t.Fatal(err)
	}
	w.decide(DecisionApprove, review.ProposalID(unit), "same")
	owned, _ := w.j.OwnershipState()
	merges, _ := w.j.DuplicateState()
	o := owned[review.ProposalID(unit)].Outcome
	if o == nil || o.As != "same" || merges[o.Instead].Status != review.ProposalApplied {
		t.Fatalf("the unit question's outcome = %+v", o)
	}
	w.decide(DecisionRetract, o.Instead, "")
}

// Two organizations a person says are unrelated are not asked about again,
// in any form, and a person can still relate any two.
func TestUnrelatedAndByHand(t *testing.T) {
	w := newFitWorld(t)
	if text := w.decide(DecisionReject, w.ask, ""); !strings.Contains(text, "not related") {
		t.Errorf("text = %q", text)
	}
	uni, desk := w.ids["Utica University"], w.ids["Welcome Desk"]
	unit := lens.ProposedEdge{FromID: uni, Label: "org_unit", RelationType: "SimpleRelation", ToID: desk}
	added, err := w.j.SubmitOwnership([]review.OwnershipProposal{{ID: review.ProposalID(unit), Kind: "org_unit",
		OwnerID: uni, AssetID: desk, Edge: unit}})
	if err != nil || len(added) != 0 {
		t.Errorf("asked again: %+v %v", added, err)
	}

	pair := review.OrgPairID(desk, uni)
	d, e, own, err := OrgPairDetail(w.Context(), w.g, pair, nil)
	if err != nil || !own || !strings.Contains(d.Text, "How does Welcome Desk relate to Utica University?") || len(e.Answers) != 6 ||
		e.Asks != "How does Welcome Desk relate to Utica University?" {
		t.Errorf("the question = %+v %+v %v %v", d, e, own, err)
	}
	for _, bad := range []string{"", "person"} {
		if _, err := Decide(context.Background(), w.g, w.j, Choice{Decision: DecisionApprove, ID: pair, As: bad, Reviewer: "jeff"}); err == nil {
			t.Errorf("answered as %q", bad)
		}
	}
	w.decide(DecisionApprove, pair, "part")
	if got := w.related("Utica University", "Welcome Desk"); len(got) != 1 || got[0] != "org_unit" {
		t.Errorf("recorded %q", got)
	}
	if _, err := Decide(context.Background(), w.g, w.j, Choice{Decision: DecisionApprove, ID: pair, As: "part", Reviewer: "jeff"}); err == nil {
		t.Error("recorded twice")
	}
	for _, bad := range []string{"pair-" + uni, "pair-" + uni + "-" + uni, review.OrgPairID(uni, "999999")} {
		if _, err := Decide(context.Background(), w.g, w.j, Choice{Decision: DecisionApprove, ID: bad, As: "part", Reviewer: "jeff"}); err == nil {
			t.Errorf("%s was answered", bad)
		}
	}
}

// A question about two organizations offers every answer, marks the one
// that fits, and departments found the same way are asked about together.
func TestOrgQuestionsAsked(t *testing.T) {
	w := newFitWorld(t)
	e, err := ExplainProposal(w.j, w.ask, nil)
	if err != nil || len(e.Answers) != 7 || e.Answers[6].As != "" {
		t.Fatalf("answers = %+v %v", e.Answers, err)
	}
	for _, a := range e.Answers {
		if a.Best != (a.As == "part") || a.Does == "" || a.Hint == "" || a.Turned != strings.HasPrefix(a.As, "has_") {
			t.Errorf("answer = %+v", a)
		}
	}

	var units []lens.WebsiteUnit
	uni, _ := w.g.GetAsset(w.Context(), w.ids["Utica University"])
	for _, n := range []string{"Campus Library", "Welcome Desk"} {
		a, _ := w.g.GetAsset(w.Context(), w.ids[n])
		units = append(units, lens.WebsiteUnit{Parent: uni, Unit: a, Fit: lens.FitPart, Signals: []string{"its website"}})
	}
	// the desk has a question already, which offers every answer
	added, err := w.j.SubmitOwnership(review.WebsiteUnitProposals(units))
	if err != nil || len(added) != 1 || added[0].Asset != "Campus Library" {
		t.Fatalf("added = %+v %v", added, err)
	}
	text, err := PendingProposalsText(w.j)
	if err != nil || !strings.Contains(text, "part fits best") {
		t.Errorf("listed = %s %v", text, err)
	}
	recs, err := PendingRecords(w.j, nil)
	if err != nil || len(recs) != 2 {
		t.Fatalf("records = %+v %v", recs, err)
	}
	for _, r := range recs {
		if !r.OrgFit || !strings.HasPrefix(r.Question, "How does ") {
			t.Errorf("record = %+v", r)
		}
		if r.AskAll != nil && r.AskAll(3) != "Are these 3 organizations part of Utica University?" {
			t.Errorf("asked together: %s", r.AskAll(3))
		}
	}
}

// A question about two organizations can be answered with another one the
// subject is a part of: that is recorded, and the question is closed.
func TestQuestionAnsweredWithAnotherOrganization(t *testing.T) {
	w := newFitWorld(t)
	text, err := Decide(t.Context(), w.g, w.j, Choice{Decision: DecisionApprove, ID: w.ask, Under: "campus library",
		Reviewer: "jeff"})
	if err != nil || !strings.Contains(text, "Campus Library") {
		t.Fatalf("reported %q, %v", text, err)
	}
	if got := w.related("Campus Library", "Welcome Desk"); len(got) != 1 || got[0] != "org_unit" {
		t.Errorf("related by %v", got)
	}
	if got := w.related("Utica University", "Welcome Desk"); len(got) != 0 {
		t.Errorf("related to the organization asked about by %v", got)
	}
	if q, ok, err := w.j.OrgQuestion(w.ask); err != nil || !ok || q.Status != review.ProposalRejected {
		t.Errorf("the question is %+v, %v", q, err)
	}
}

// The organization that is the right one takes every answer, as the one
// asked about does, and is never the subject itself.
func TestAnotherOrganizationTakesEveryAnswer(t *testing.T) {
	w := newFitWorld(t)
	o, err := ParentChoices(t.Context(), w.g, w.j, w.ask)
	if err != nil || len(o.Parents) != 1 || o.Parents[0].Under != w.ids["Utica University"] || o.As != lens.FitPart ||
		o.Unrecorded {
		t.Errorf("offered %+v, %v", o, err)
	}
	e, err := ExplainProposal(w.j, w.ask, nil)
	if err != nil || e.Subject == nil || e.Subject.ID != w.ids["Welcome Desk"] || e.Other == nil ||
		e.Other.ID != w.ids["Utica University"] {
		t.Errorf("about %+v and %+v, %v", e.Subject, e.Other, err)
	}

	c := Choice{Decision: DecisionApprove, ID: w.ask, As: "subsidiary", Under: w.ids["Welcome Desk"], Reviewer: "jeff"}
	if _, err := Decide(t.Context(), w.g, w.j, c); err == nil {
		t.Error("an organization became its own subsidiary")
	}
	c.Under = w.ids["Campus Library"]
	if _, err := Decide(t.Context(), w.g, w.j, c); err != nil {
		t.Fatal(err)
	}
	if got := w.related("Campus Library", "Welcome Desk"); len(got) != 1 || got[0] != "subsidiary" {
		t.Errorf("related by %v", got)
	}
	if q, ok, err := w.j.OrgQuestion(w.ask); err != nil || !ok || q.Status != review.ProposalRejected {
		t.Errorf("the question is %+v, %v", q, err)
	}
}
