// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"slices"
	"strings"
	"testing"
)

// withProposals gives the world two pending proposals, and answers the
// questions and the decisions as the server does.
func withProposals(w *world) {
	w.proposals = []obj{
		{"id": "dup-1", "kind": "merge", "heading": "Acme Example and Example Vendor are one organization",
			"reason": "settles which organization is which, so the proposals about either are decided once; score 0.60",
			"about":  "org2", "assets": []any{w.node("org1"), w.node("org2")}},
		{"id": "own-2", "kind": "ownership", "heading": "Acme Example owns 198.51.100.0/24", "reason": "score 0.90",
			"about": "nb1", "assets": []any{w.node("org1"), w.node("nb1")}},
	}
	w.answers["confirm"] = answerFunc(func(c *call, _ *world) any {
		verb := "Reject"
		if c.Query.Get("decision") == "approve" {
			verb = "Approve"
		}
		return obj{"writes": true, "message": verb + " proposal " + c.Query.Get("id") +
			"? This changes the Asset Database."}
	})
	w.answers["decide"] = answerFunc(func(c *call, w *world) any {
		w.mu.Lock()
		defer w.mu.Unlock()
		decisions, _ := c.Body.(map[string]any)["decisions"].([]any)
		var ids []string
		results := []any{}
		for _, d := range decisions {
			m := d.(map[string]any)
			ids = append(ids, m["id"].(string))
			results = append(results, obj{"id": m["id"], "decision": m["decision"], "ok": true, "text": "done"})
		}
		w.proposals = slices.DeleteFunc(w.proposals, func(p obj) bool { return slices.Contains(ids, p["id"].(string)) })
		return obj{"results": results, "decided": ids, "changed": []any{}, "gone": []any{}}
	})
}

func showProposals(p *page) {
	p.t.Helper()
	p.menu("Window")
	p.loc("#winReview").click()
	p.loc("#ovProposals").check()
	p.loc("#proposalList li").expectCount(2)
}

func TestReviewCountsByKind(t *testing.T) {
	w := newWorld()
	withProposals(w)
	p := open(t, w, "")
	showProposals(p)

	p.loc("#proposalNote").expectContains("2 awaiting a decision")
	p.loc("#proposalList").expectContains("Acme Example owns 198.51.100.0/24")
	p.loc("#proposalKind").selectOption("merge")
	p.loc("#proposalList li").expectCount(1)
	p.noProblems()
}

func TestReviewKeepsTheServersOrder(t *testing.T) {
	w := newWorld()
	withProposals(w)
	p := open(t, w, "")
	showProposals(p)

	items := p.loc("#proposalList li")
	items.nth(0).loc(".rank").expectText("1.")
	items.nth(0).expectContains("one organization")
	items.nth(0).loc(".why").expectContains("settles which organization is which")
	items.nth(1).loc(".rank").expectText("2.")
	items.nth(1).loc(".why").expectText("score 0.90")

	// a kind shown alone keeps each proposal's place among them all
	p.loc("#proposalKind").selectOption("ownership")
	items.expectCount(1)
	items.first().loc(".rank").expectText("2.")
	p.noProblems()
}

func TestReviewConfirmPostsWhatWasTicked(t *testing.T) {
	w := newWorld()
	withProposals(w)
	p := open(t, w, "")
	showProposals(p)

	p.loc("#batchApprove").expectDisabled()
	p.loc("#proposalList li").hasText("owns 198.51.100.0/24").first().role("checkbox", "").first().check()
	p.loc("#batchApprove").expectText("Approve 1 ticked…")
	p.loc("#batchApprove").click()

	p.details().loc("h2").expectText("Confirm the decision")
	p.details().expectContains("Nothing is decided until you press Confirm.")
	p.details().loc(".confirm").first().expectContains("Approve proposal own-2? This changes the Asset Database.")
	if n := len(w.called("decide")); n != 0 {
		t.Fatalf("%d decisions were posted before Confirm", n)
	}

	p.details().roleExact("button", "Confirm").first().click()
	p.details().loc("h2").expectText("Decided")
	p.details().expectContains("Approved own-2")
	posts := w.called("decide")
	if len(posts) != 1 {
		t.Fatalf("%d decisions were posted", len(posts))
	}
	if posts[0].Method != "POST" || !strings.Contains(posts[0].ContentType, "application/json") ||
		jsonOf(posts[0].Body) != `{"decisions":[{"decision":"approve","id":"own-2"}]}` {
		t.Errorf("the decision posted %s %s %s", posts[0].Method, posts[0].ContentType, jsonOf(posts[0].Body))
	}
	p.loc("#proposalList li").expectCount(1)
	p.noProblems()
}

func TestReviewCancelDecidesNothing(t *testing.T) {
	w := newWorld()
	withProposals(w)
	p := open(t, w, "")
	showProposals(p)

	p.loc("#tickAll").click()
	p.loc("#batchReject").expectText("Reject 2 ticked…")
	p.loc("#batchReject").click()
	p.details().loc("h2").expectText("Confirm 2 decisions")
	p.details().loc(".confirm").nth(1).expectContains("Reject proposal own-2? This changes the Asset Database.")
	p.details().role("button", "Cancel").first().click()
	p.details().expectContains("Nothing was decided.")
	if n := len(w.called("decide")); n != 0 {
		t.Errorf("%d decisions were posted", n)
	}
}

func TestReviewRefusedQuestionIsLeftOut(t *testing.T) {
	w := newWorld()
	withProposals(w)
	w.answers["confirm"] = answerFunc(func(c *call, _ *world) any {
		if c.Query.Get("id") == "dup-1" {
			return reply{400, obj{"error": "this merge was superseded"}}
		}
		return obj{"writes": true, "message": "Reject proposal own-2?"}
	})
	p := open(t, w, "")
	showProposals(p)

	p.loc("#tickAll").click()
	p.loc("#batchReject").click()
	p.details().expectContains("this merge was superseded This one will not be decided.")
	p.details().roleRe("button", "^Confirm").first().click()
	p.waitFor(func() (bool, string) { return len(w.called("decide")) == 1, "the decisions were not posted" })
	if got := jsonOf(w.called("decide")[0].Body); got != `{"decisions":[{"decision":"reject","id":"own-2"}]}` {
		t.Errorf("posted %s", got)
	}
}

func TestReviewReadOnlyLinkCannotDecide(t *testing.T) {
	w := newWorld()
	withProposals(w)
	w.review = obj{"can_decide": false, "reason": "This explorer was opened through a read-only connection."}
	p := open(t, w, "")
	showProposals(p)

	p.loc("#proposalList").role("checkbox", "").expectCount(0)
	p.loc("#reviewActions").expectHidden()
	p.loc("#reviewReason").expectText("This explorer was opened through a read-only connection.")
	p.loc("#proposalList").role("button", "").first().click()
	p.details().expectContains("Evidence: made up.")
	p.details().expectContains("Decide through your assistant")
	p.details().role("button", "Approve…").expectCount(0)
	if n := len(w.called("decide")); n != 0 {
		t.Errorf("%d decisions were posted", n)
	}
	p.noProblems()
}

func TestReviewOneProposalApprovedFromItsDetails(t *testing.T) {
	w := newWorld()
	withProposals(w)
	p := open(t, w, "")
	showProposals(p)

	p.loc("#proposalList").roleRe("button", `owns 198\.51\.100\.0/24`).first().click()
	p.details().loc("h2").expectText("Acme Example owns 198.51.100.0/24")
	p.details().expectContains("The database is changed as the proposal says.")
	p.details().role("button", "Approve…").first().click()
	p.details().loc(".confirm").first().expectContains("Approve proposal own-2?")
	p.details().roleExact("button", "Confirm").first().click()
	p.details().expectContains("Approved own-2")
	if got := jsonOf(w.called("decide")[0].Body); got != `{"decisions":[{"decision":"approve","id":"own-2"}]}` {
		t.Errorf("posted %s", got)
	}
	p.noProblems()
}

// The Graph link of a proposal opens the graph at the asset its question is
// about, selected, with the others and the proposal's line around it; once
// decided there, the line goes.
func TestReviewLeadsToWhatIsAskedAbout(t *testing.T) {
	w := newWorld()
	withRuns(w)
	p := openApp(t, w, "review")
	ask := p.loc(`.ask[data-id="own-2"]`)
	ask.expectContains("Does Acme Example own 198.51.100.0/24?")
	ask.getText("Graph").click()
	p.ready()
	p.expectHash("focus", "nb1")
	p.details().loc("h2").first().expectText("198.51.100.0/24")
	line := func() (bool, string) {
		var e *struct{ Label string }
		p.call("edgeData", &e, "prop:own-2")
		return e != nil && e.Label == "ownership", "the proposal's line is not drawn"
	}
	p.waitFor(line)
	var tapped bool
	if p.call("tapEdge", &tapped, "prop:own-2"); !tapped {
		t.Fatal("the proposal's line cannot be clicked")
	}
	p.details().loc(".decide").role("button", "Approve").first().click()
	p.details().role("button", "Confirm").first().click()
	p.waitFor(func() (bool, string) {
		drawn, _ := line()
		return !drawn, "the decided proposal's line is still drawn"
	})
	p.noProblems()
}

// A proposal decided in the meantime still leads to its asset.
func TestReviewLinkOfADecidedProposal(t *testing.T) {
	w := newWorld()
	withProposals(w)
	p := open(t, w, "focus=nb1&proposal=own-9")
	p.expectHash("focus", "nb1")
	p.details().loc("h2").first().expectText("198.51.100.0/24")
	p.noProblems()
}
