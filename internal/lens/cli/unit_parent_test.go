// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v6/internal/lens"
	"github.com/owasp-amass/amass/v6/internal/review"
	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// unitWorld is a stored university and proposals for units two documents of
// its library's site and one of its main site name.
type unitWorld struct {
	*testing.T
	g    oamrepo.Adapter
	j    *review.Journal
	top  graph.Asset
	unit map[string]string // unit -> proposal ID
}

const libraries = "Example Libraries"

func newUnitWorld(t *testing.T) unitWorld {
	t.Helper()
	repo, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "units.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	w := unitWorld{T: t, g: oamrepo.Adapter{Repo: repo}, unit: map[string]string{},
		j: &review.Journal{Path: filepath.Join(t.TempDir(), "j.jsonl")}}
	w.top = w.org("acme", "Acme University")
	w.submit(w.candidate("Access Services", libraries), w.candidate("Shipping", libraries),
		w.candidate("Grants", ""))
	return w
}

func (w unitWorld) org(key, name string) graph.Asset {
	w.Helper()
	e, err := w.g.Repo.CreateAsset(context.Background(), &oamorg.Organization{ID: key, Name: name})
	if err != nil {
		w.Fatal(err)
	}
	a, err := w.g.GetAsset(context.Background(), e.ID)
	if err != nil {
		w.Fatal(err)
	}
	return a
}

func (w unitWorld) candidate(name, under string) lens.RelationCandidate {
	c := lens.RelationCandidate{FromID: w.top.ID, From: "Acme University", Label: "org_unit", To: name + " (new unit)",
		Confidence: 40, Site: "www.acme.example", EvidenceIDs: []string{"file-" + name}}
	parent := w.top
	if under != "" {
		c.Site = "library.acme.example"
		c.Under = &lens.UnitParent{Key: lens.UnitKey(w.top, under), Name: under, Why: "the pages are titled"}
		parent = c.Under.Asset()
	}
	c.NewTo = &lens.NewAsset{Type: "Organization", Key: lens.UnitKey(parent, name), Name: name}
	return c
}

func (w unitWorld) submit(c ...lens.RelationCandidate) {
	w.Helper()
	added, err := w.j.SubmitRelations(review.RelationProposals(lens.RelationReport{Kind: lens.DocumentRelationKind,
		Candidates: c}))
	if err != nil {
		w.Fatal(err)
	}
	for _, p := range added {
		w.unit[p.NewTo.Name] = p.ID
	}
}

func (w unitWorld) decide(decision, unit, under string) (string, error) {
	return Decide(context.Background(), w.g, w.j, Choice{Decision: decision, ID: w.unit[unit], Under: under,
		Reviewer: "jeff"})
}

func (w unitWorld) must(decision, unit, under string) string {
	w.Helper()
	text, err := w.decide(decision, unit, under)
	if err != nil {
		w.Fatalf("%s %s under %q: %v", decision, unit, under, err)
	}
	return text
}

// tree is every organization below the university, as "parent > unit".
func (w unitWorld) tree() string {
	w.Helper()
	members, err := lens.OrganizationsBelow(context.Background(), w.g, w.top)
	if err != nil {
		w.Fatal(err)
	}
	names := map[string]string{}
	var out []string
	for _, m := range members {
		names[m.Organization.ID] = graph.AssetLabel(m.Organization)
		if m.Depth > 0 {
			out = append(out, names[m.ParentID]+" > "+names[m.Organization.ID])
		}
	}
	slices.Sort(out)
	return strings.Join(out, "; ")
}

func (w unitWorld) wantTree(want string) {
	w.Helper()
	if got := w.tree(); got != want {
		w.Fatalf("recorded %q, want %q", got, want)
	}
}

func (w unitWorld) organizations() int {
	w.Helper()
	all, err := w.g.FindAssets(context.Background(), "Organization", time.Time{}, 0)
	if err != nil {
		w.Fatal(err)
	}
	return len(all)
}

// Approving a unit records it under the part of the organization its
// document's site is of. The part is recorded once for all of them, and goes
// when the last of them is taken back.
func TestApproveUnitUnderANewPart(t *testing.T) {
	w := newUnitWorld(t)
	if text := w.must(DecisionApprove, "Access Services", ""); !strings.Contains(text, libraries+" --org_unit-->") {
		t.Errorf("reported %q", text)
	}
	w.must(DecisionApprove, "Shipping", "")
	w.wantTree("Acme University > Example Libraries; Example Libraries > Access Services; Example Libraries > Shipping")

	w.must(DecisionRetract, "Access Services", "")
	w.wantTree("Acme University > Example Libraries; Example Libraries > Shipping")
	w.must(DecisionRetract, "Shipping", "")
	w.wantTree("")
	if n := w.organizations(); n != 1 {
		t.Errorf("%d organizations are left, want the university alone", n)
	}
}

// A person can choose any part of the organization, by name in any case or
// by ID, a new one, or the organization itself.
func TestApproveUnitUnderAChosenPart(t *testing.T) {
	w := newUnitWorld(t)
	w.must(DecisionApprove, "Grants", "new:Office of  Research")
	w.wantTree("Acme University > Office of Research; Office of Research > Grants")
	w.must(DecisionApprove, "Shipping", "OFFICE OF RESEARCH")
	w.must(DecisionApprove, "Access Services", "acme university")
	w.wantTree("Acme University > Access Services; Acme University > Office of Research; " +
		"Office of Research > Grants; Office of Research > Shipping")

	other := w.org("other", "Example Press")
	w.submit(w.candidate("Bindery", libraries), w.candidate("Printing", libraries))
	w.must(DecisionApprove, "Bindery", other.ID)
	if has, _ := w.g.Edges(context.Background(), other.ID, "out", "org_unit", time.Time{}); len(has) != 1 {
		t.Errorf("the organization chosen by its ID has %d units", len(has))
	}
	for under, says := range map[string]string{"Nowhere Office": "new:Nowhere Office", "new: ": "name or ID",
		"new:Printing": "part of itself"} {
		if _, err := w.decide(DecisionApprove, "Printing", under); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("under %q: %v, want %q", under, err, says)
		}
	}
	if _, err := w.decide(DecisionReject, "Printing", other.ID); err == nil {
		t.Error("a rejection took -under")
	}
}

// The part chosen for one document's unit is what the others from the same
// site are proposed under, and no other site's.
func TestChosenPartIsRemembered(t *testing.T) {
	w := newUnitWorld(t)
	real := w.org("lib", "The Libraries of Acme")
	w.must(DecisionApprove, "Access Services", real.ID)

	p, err := w.j.PendingRelation(w.unit["Shipping"])
	if err != nil || p.Under == nil || p.Under.ID != real.ID || !strings.Contains(p.Under.Why, "Access Services") {
		t.Fatalf("shipping is proposed under %+v (%v), want the part chosen", p.Under, err)
	}
	if p, _ := w.j.PendingRelation(w.unit["Grants"]); p.Under != nil {
		t.Errorf("a unit from another site is proposed under %+v", p.Under)
	}
	o, err := ParentChoices(context.Background(), w.g, w.j, w.unit["Grants"])
	if err != nil || o.More || len(o.Parents) != 1 || !o.Parents[0].Best || o.Parents[0].Under != w.top.ID {
		t.Errorf("choices %+v, %v", o, err)
	}
}

// Approving an applied unit with another part moves it, with what is linked
// to it, and taking it back removes it from there.
func TestMoveUnit(t *testing.T) {
	w := newUnitWorld(t)
	w.must(DecisionApprove, "Grants", "")
	w.must(DecisionApprove, "Shipping", "")
	before := w.organizations()
	if text := w.must(DecisionApprove, "Grants", libraries); !strings.Contains(text, "Moved Grants") {
		t.Errorf("reported %q", text)
	}
	w.wantTree("Acme University > Example Libraries; Example Libraries > Grants; Example Libraries > Shipping")
	if w.organizations() != before {
		t.Error("the unit was not kept")
	}
	if _, err := w.decide(DecisionApprove, "Grants", libraries); err == nil || !strings.Contains(err.Error(), "already") {
		t.Errorf("moving it where it is: %v", err)
	}
	if _, err := w.decide(DecisionApprove, "Grants", ""); err == nil {
		t.Error("an applied proposal was approved again")
	}

	// the part made for them goes with the last one moved out
	w.must(DecisionApprove, "Shipping", "Grants")
	w.must(DecisionApprove, "Grants", "Acme University")
	w.wantTree("Acme University > Grants; Grants > Shipping")
	if _, err := w.decide(DecisionApprove, "Grants", "Shipping"); err == nil {
		t.Error("a unit was moved below itself")
	}
	if _, err := w.decide(DecisionRetract, "Grants", ""); err == nil || !strings.Contains(err.Error(), "Shipping") {
		t.Errorf("taking back a unit that has parts: %v", err)
	}
	w.must(DecisionRetract, "Shipping", "")
	w.must(DecisionRetract, "Grants", "")
	w.wantTree("")
}

// A unit proposed directly in the organization is asked about once a later
// search says which part of it the same document's site is of: the first
// proposal waits no more.
func TestPlacedUnitReplacesTheUnplaced(t *testing.T) {
	w := newUnitWorld(t)
	old := w.unit["Grants"]
	other := w.candidate("Shipping", "")
	other.EvidenceIDs = []string{"file-elsewhere"}
	w.submit(w.candidate("Grants", libraries), other)
	if _, err := w.j.PendingRelation(old); err == nil {
		t.Error("the unplaced proposal still waits")
	}
	if _, err := w.j.PendingRelation(w.unit["Shipping"]); err != nil {
		t.Errorf("a unit another document names was dropped: %v", err)
	}
}

// The choices are the organization and its parts, each below its parent,
// with the one proposed marked and the one to be recorded first.
func TestParentChoices(t *testing.T) {
	w := newUnitWorld(t)
	w.must(DecisionApprove, "Grants", "new:Office of Research")
	o, err := ParentChoices(context.Background(), w.g, w.j, w.unit["Shipping"])
	if err != nil || o.As != lens.FitPart || !o.Unrecorded {
		t.Fatalf("choices %+v, %v", o, err)
	}
	var got []string
	for _, c := range o.Parents {
		line := strings.Repeat(">", c.Depth) + c.Name
		if c.Best {
			line += " (best)"
		}
		if c.New {
			line += " " + c.Under
		}
		got = append(got, line)
	}
	want := "Acme University, >Example Libraries (best) new:Example Libraries, >Office of Research, >>Grants"
	if strings.Join(got, ", ") != want {
		t.Errorf("choices %q, want %q", got, want)
	}

	if c, err := ParentChoices(context.Background(), w.g, w.j, "own-0123456789abcdef"); err != nil || c.Parents != nil {
		t.Errorf("another kind of proposal has the choices %+v, %v", c, err)
	}
}

// The units of one site are asked about together, in words that say where
// they go and what else is recorded.
func TestUnitsAskedTogether(t *testing.T) {
	w := newUnitWorld(t)
	recs, err := PendingRecords(w.j, nil)
	if err != nil {
		t.Fatal(err)
	}
	alike := map[string][]PendingRecord{}
	for _, r := range recs {
		alike[r.Alike] = append(alike[r.Alike], r)
	}
	for _, list := range alike {
		if list[0].NewUnit == "Grants" {
			if len(list) != 1 || list[0].Question != "Is Grants a part of Acme University?" {
				t.Errorf("grants is asked as %+v", list)
			}
			continue
		}
		if len(list) != 2 || list[0].AskAll(2) != "Are these 2 units parts of Example Libraries?" {
			t.Fatalf("the library's units are asked as %+v", list)
		}
		e, err := ExplainAlike(w.j, []string{list[0].ID, list[1].ID}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(e.Means, "library.acme.example") || !strings.HasPrefix(e.Approve,
			"Example Libraries is not recorded yet") || len(e.Clues) != 1 {
			t.Errorf("explained as %+v", e)
		}
	}
	text, err := PendingProposalsText(w.j)
	if err != nil || !strings.Contains(text, "part of: Example Libraries, in Acme University, which is recorded with it") {
		t.Errorf("listed as %q, %v", text, err)
	}
}

// Saying that a unit is a part of an organization below the one it is
// recorded in moves it there; of one elsewhere, it is a part of both.
func TestRelatingMovesAUnitDown(t *testing.T) {
	w := newUnitWorld(t)
	w.must(DecisionApprove, "Grants", "")
	w.must(DecisionApprove, "Shipping", "")
	ids := map[string]string{}
	members, err := lens.OrganizationsBelow(context.Background(), w.g, w.top)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range members {
		ids[graph.AssetLabel(m.Organization)] = m.Organization.ID
	}
	part := func(of string) string {
		t.Helper()
		text, err := Decide(context.Background(), w.g, w.j, Choice{Decision: DecisionApprove, As: "part",
			ID: review.OrgPairID(ids["Grants"], of), Reviewer: "jeff"})
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	if text := part(ids[libraries]); !strings.Contains(text, "Moved Grants") {
		t.Errorf("reported %q", text)
	}
	w.wantTree("Acme University > Example Libraries; Example Libraries > Grants; Example Libraries > Shipping")

	other := w.org("other", "Example Press")
	part(other.ID)
	w.wantTree("Acme University > Example Libraries; Example Libraries > Grants; Example Libraries > Shipping")
	if has, _ := w.g.Edges(context.Background(), other.ID, "out", "org_unit", time.Time{}); len(has) != 1 {
		t.Errorf("the other organization has %d units", len(has))
	}
}
