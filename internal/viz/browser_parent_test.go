// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"testing"
)

// withUnits are two proposals for units a library's documents name, asked
// together, with the organizations they can be parts of.
func withUnits(w *world) {
	withProposals(w)
	w.answers["review"] = obj{"can_decide": true}
	unit := func(id, name string) obj {
		return obj{"id": id, "kind": "relation", "heading": "Relationship proposals", "new_unit": name, "unit": true, "about": "org1",
			"question": "Is " + name + " a part of Example Libraries?", "assets": []any{obj{"id": "org1",
				"label": "Acme Example", "type": "Organization"}}}
	}
	w.proposals = []obj{unit("doc-1", "Access Services"), unit("doc-2", "Shipping")}
	detail := answerFunc(func(c *call, _ *world) any {
		return obj{"id": c.Query.Get("id"), "status": "proposed", "text": "the record", "plain": obj{
			"means":   "A document of Acme Example names Access Services, which no source has recorded.",
			"approve": "Example Libraries is not recorded yet: it will be. Access Services will be recorded as a part of it.",
			"reject":  "Nothing will be recorded."},
			"parents_as": "part", "new_parent": true, "parents": []any{obj{"under": "org1", "name": "Acme Example", "depth": 0},
				obj{"under": "new:Example Libraries", "name": "Example Libraries", "depth": 1, "best": true, "new": true,
					"why": "the pages are titled \"Example Libraries - Acme Example\""},
				obj{"under": "org9", "name": "Office of Research", "depth": 1}}}
	})
	w.answers["proposal"], w.answers["proposals_alike"] = detail, detail
}

func alikeUnits(w *world) {
	w.together = []obj{{"ids": []any{"doc-1", "doc-2"}, "question": "Are these 2 units parts of Example Libraries?"}}
}

// decisions are the decisions a page posted last.
func decisions(p *page, w *world) []map[string]any {
	p.t.Helper()
	lastDecision(p, w)
	posted := w.called("decide")
	var out []map[string]any
	for _, d := range posted[len(posted)-1].Body.(map[string]any)["decisions"].([]any) {
		out = append(out, d.(map[string]any))
	}
	return out
}

// The units one site's documents name are approved together under the part
// proposed, which the page says is not recorded yet.
func TestReviewPlacesUnitsTogether(t *testing.T) {
	w := newWorld()
	withRuns(w)
	withUnits(w)
	alikeUnits(w)
	p := openApp(t, w, "review")
	p.loc(".ask.group .names").expectText("Access Services, Shipping")
	p.loc(".ask.group").role("button", "Approve all…").first().click()
	p.loc("#ask .parents").first().loc(".parent").expectCount(3)
	p.loc("#ask").expectContains("not recorded yet")
	p.loc("#ask").expectContains("Example Libraries is not recorded yet: it will be.")
	p.loc("#askYes").click()
	for _, d := range decisions(p, w) {
		if d["under"] != "new:Example Libraries" || d["decision"] != "approve" {
			t.Errorf("decided %v", d)
		}
	}
	p.noProblems()
}

// Any other organization of the family, any stored one, or one not recorded
// yet can be chosen, and what approving does is said for it.
func TestReviewChoosesAnotherParent(t *testing.T) {
	w := newWorld()
	withRuns(w)
	withUnits(w)
	p := openApp(t, w, "review")
	ask := p.loc("#ask")
	p.loc(".ask").nth(0).role("button", "Approve…").click()
	ask.loc(".parent").nth(2).click()
	ask.expectContains("It will be recorded as a part of Office of Research.")
	p.waitFor(func() (bool, string) {
		asked := w.called("confirm")
		return asked[len(asked)-1].Query.Get("under") == "org9", "the question was not asked again for the choice"
	})

	ask.loc(".parent").nth(3).click()
	ask.expectContains("Choose the organization first.")
	p.loc("#askYes").click()
	p.loc("#askError").expectContains("Choose the organization")
	ask.loc(".orgpick").expectCount(1)
	ask.loc(".rest input[type=text]").first().fill("vendor")
	ask.loc("ul.orgpick").role("button", "Example Vendor").click()
	ask.expectContains("as a part of Example Vendor.")

	ask.loc(".parent").nth(4).click()
	ask.loc(".rest input[maxlength='180']").fill("Office of Maps")
	ask.expectContains("Office of Maps is not recorded yet: it will be, as a part of Acme Example.")
	p.loc("#askYes").click()
	if d := lastDecision(p, w); d["under"] != "new:Office of Maps" {
		t.Errorf("decided %v", d)
	}
	p.noProblems()
}

// The card itself offers another organization, which goes straight to
// finding it by its name.
func TestReviewCardOffersAnotherOrganization(t *testing.T) {
	w := newWorld()
	withRuns(w)
	withUnits(w)
	p := openApp(t, w, "review")
	p.loc(".ask").nth(0).role("button", "Another organization…").click()
	ask := p.loc("#ask")
	ask.expectContains("Choose the organization first.")
	ask.loc(".rest input[type=text]").first().fill("vendor")
	ask.loc("ul.orgpick").role("button", "Example Vendor").click()
	ask.expectContains("It will be recorded as a part of Example Vendor.")
	p.loc("#askYes").click()
	if d := lastDecision(p, w); d["id"] != "doc-1" || d["under"] != "org2" || d["decision"] != "approve" {
		t.Errorf("decided %v", d)
	}
	p.noProblems()
}

// The graph's details offer it too.
func TestGraphOffersAnotherOrganization(t *testing.T) {
	w := newWorld()
	withUnits(w)
	p := open(t, w, "focus=org1")
	showProposals(p)
	p.loc("#proposalList li button").first().click()
	d := p.details()
	d.role("button", "Another organization…").first().click()
	d.expectContains("Choose the organization first.")
	d.loc(".rest input[type=text]").first().fill("vendor")
	d.loc("ul.orgpick").role("button", "Example Vendor").click()
	d.expectContains("It will be recorded as a part of Example Vendor.")
	d.roleExact("button", "Confirm").first().click()
	if got := lastDecision(p, w); got["under"] != "org2" {
		t.Errorf("decided %v", got)
	}
	p.noProblems()
}

// The graph asks the same.
func TestGraphChoosesAParent(t *testing.T) {
	w := newWorld()
	withUnits(w)
	p := open(t, w, "focus=org1")
	showProposals(p)
	p.loc("#proposalList li").first().role("checkbox", "").first().check()
	p.loc("#batchApprove").click()
	d := p.details()
	d.loc(".parent").nth(2).click()
	d.expectContains("It will be recorded as a part of Office of Research.")
	d.roleExact("button", "Confirm").first().click()
	if got := lastDecision(p, w); got["under"] != "org9" {
		t.Errorf("decided %v", got)
	}
	p.noProblems()
}
