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
			"reason": "Best decided first: it settles which record is which organization. The evidence is fair (60 of 100).",
			"about":  "org2", "assets": []any{w.node("org1"), w.node("org2")}},
		{"id": "own-2", "kind": "ownership", "heading": "Acme Example owns 198.51.100.0/24", "reason": "The evidence is strong (90 of 100).",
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
	items.nth(0).loc(".why").expectContains("Best decided first: it settles")
	items.nth(1).loc(".rank").expectText("2.")
	items.nth(1).loc(".why").expectText("The evidence is strong (90 of 100).")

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
	p.details().expectContains("✓ Approved: Acme Example owns 198.51.100.0/24")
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
	p.details().loc(".why .means").expectContains("Amass found signs that")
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
	p.details().loc(".why").expectContains("What your decision does")
	p.details().role("button", "Approve…").first().click()
	p.details().loc(".confirm").first().expectContains("Approve proposal own-2?")
	p.details().roleExact("button", "Confirm").first().click()
	p.details().expectContains("✓ Approved: Acme Example owns 198.51.100.0/24")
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
	ask.expectContains("Does 198.51.100.0/24 belong to Acme Example?")
	ask.getText("Graph").click()
	p.intoGraph()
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

// Why? says in plain words what a proposal means, what it rests on, what is
// known about the asset and what each decision does; the record is under
// them for who wants it.
func TestWhyIsInPlainWords(t *testing.T) {
	w := newWorld()
	withRuns(w)
	p := openApp(t, w, "review")
	ask := p.loc(`.ask[data-id="own-2"]`)
	ask.getText("Why?").click()
	why := ask.loc(".why")
	why.loc(".means").expectText("Amass found signs that 198.51.100.0/24 belongs to Acme Example.")
	why.loc("li.warn").expectCount(1)
	for _, want := range []string{"Weak clue", "Keep in mind: An internet provider", "Together the evidence is weak (50 of 100)",
		"It would reject this, and is 70% sure. Nothing else ties", "What is known about 198.51.100.0/24",
		"Not recorded. The registration of 198.51.100.0/24", "198.51.100.7 (IP address)", "RDAP, DNS",
		"will be recorded as belonging to Acme Example"} {
		why.expectContains(want)
	}
	why.loc(".record pre").expectHidden()
	why.loc(".record summary").click()
	why.loc(".record pre").expectContains("evidence: made up")
	// pressing it again puts it away
	ask.getText("Why?").click()
	why.expectHidden()
	p.noProblems()
}

// In the graph too a proposal is asked, confirmed and told in plain words:
// no ID, kind or score of the model, but in the full record.
func TestGraphReviewIsInPlainWords(t *testing.T) {
	w := newWorld()
	withRuns(w)
	p := open(t, w, "")
	showProposals(p)
	item := p.loc(`#proposalList li[data-proposal="own-2"]`)
	item.expectContains("Does 198.51.100.0/24 belong to Acme Example?")
	item.loc(".kindbadge").expectText("Who it belongs to")
	item.role("button", "").first().click()
	p.details().loc("h2").expectText("Does 198.51.100.0/24 belong to Acme Example?")
	p.details().loc(".why").expectContains("Weak clue")
	p.details().loc(".why .record pre").expectHidden()

	p.details().loc(".decide").role("button", "Reject…").first().click()
	card := p.details().loc(".confirm").first()
	card.loc("h3").expectText("Reject: Does 198.51.100.0/24 belong to Acme Example?")
	card.loc("p").expectText("Nothing will be recorded, and Amass will not ask about it again.")
	card.loc(".record pre").expectHidden()
	p.details().roleExact("button", "Confirm").first().click()
	p.details().loc(".results").expectContains("✓ Rejected: Does 198.51.100.0/24 belong to Acme Example?")
	p.noProblems()
}

// A link to one proposal brings it into view with its reasons open, and one
// decided meanwhile is said to be.
func TestReviewOpensAtTheProposalAsked(t *testing.T) {
	w := newWorld()
	withRuns(w)
	// enough before it that it starts out of view
	for i := range 20 {
		w.proposals = slices.Insert(w.proposals, 0, obj{"id": "rel-" + string(rune('a'+i)), "kind": "relation", "heading": "Relationship proposals",
			"question": "Is Acme Example related to Example Vendor?", "about": "org2", "assets": []any{w.node("org1"), w.node("org2")}})
	}
	p := openApp(t, w, "review/own-2")
	ask := p.loc(".ask.asked")
	ask.expectCount(1)
	ask.expectAttr("data-id", "own-2")
	ask.loc(".why .means").expectContains("Amass found signs that")
	p.waitFor(func() (bool, string) {
		var seen bool
		p.eval(`(() => { const { top, bottom } = document.querySelector('.ask.asked .q').getBoundingClientRect(); return top >= 0 && bottom <= innerHeight; })()`, &seen)
		return seen, "the proposal asked for is out of view"
	})
	p.noProblems()
}

func TestReviewSaysWhenTheProposalAskedIsDecided(t *testing.T) {
	w := newWorld()
	withRuns(w)
	p := openApp(t, w, "review/own-9")
	p.loc("#notWaiting").expectContains("not waiting any more")
	p.loc(".ask").expectCount(2)
	p.noProblems()
}

// Proposals that ask the same on the same evidence are one card, decided at
// once, or one by one.
func TestReviewAsksTheSameOnce(t *testing.T) {
	w := newWorld()
	withRuns(w)
	var ids []any
	for _, block := range []string{"203.0.113.0/25", "203.0.113.128/25", "192.0.2.0/24"} {
		id := "hdom-" + block
		ids = append(ids, id)
		w.proposals = append(w.proposals, obj{"id": id, "kind": "scope_expansion", "heading": "Scope expansions",
			"reason": "The evidence is weak (50 of 100).", "question": "Is " + block + " part of Acme Example?", "about": block,
			"assets": []any{w.node("org1"), obj{"id": block, "type": "Netblock", "label": block}}})
	}
	w.together = []obj{{"ids": ids, "question": "Are these 3 networks part of Acme Example?",
		"reason": "The evidence is weak (50 of 100)."}}
	w.answers["proposals_alike"] = answerFunc(func(c *call, _ *world) any {
		return obj{"status": "proposed", "text": "", "plain": obj{
			"means":   "Amass found signs that each of these 3 networks may belong to Acme Example.",
			"approve": "Amass will count each of these 3 networks as part of Acme Example.",
			"reject":  "Amass will leave each of these 3 networks out of Acme Example."}}
	})
	p := openApp(t, w, "review")
	group := p.loc(".ask.group")
	group.expectCount(1)
	group.loc(".q").first().expectText("Are these 3 networks part of Acme Example?")
	group.loc(".names").expectText("203.0.113.0/25, 203.0.113.128/25, 192.0.2.0/24")
	p.loc("#page .m").first().expectContains("5 proposals wait")
	group.loc(".whys").first().click()
	group.loc(".why .means").first().expectContains("each of these 3 networks")

	// one of them alone
	group.loc(".each").expectHidden()
	group.loc(".opens").click()
	group.loc(".each .ask").expectCount(3)
	group.loc(".each .ask").nth(1).role("button", "Approve…").click()
	p.loc("#ask .asked").expectText("Is 203.0.113.128/25 part of Acme Example?")
	p.loc("#askNo").click()

	// all of them at once
	group.role("button", "Reject all…").first().click()
	p.loc("#askTitle").expectText("Reject all 3?")
	p.loc("#ask").expectContains("Amass will leave each of these 3 networks out")
	if n := len(w.called("decide")); n != 0 {
		t.Fatalf("%d decisions were posted before Confirm", n)
	}
	w.mu.Lock()
	w.together = nil
	w.mu.Unlock()
	p.loc("#askYes").click()
	p.loc(".ask").expectCount(2)
	got := w.called("decide")
	if len(got) != 1 {
		t.Fatalf("decided in %d requests", len(got))
	}
	list := got[0].Body.(map[string]any)["decisions"].([]any)
	if len(list) != 3 || list[2].(map[string]any)["id"] != ids[2] || list[0].(map[string]any)["decision"] != "reject" {
		t.Errorf("decided %v", list)
	}
	p.noProblems()
}

// A link to a proposal asked with others opens the card at that one.
func TestReviewOpensAtOneOfThoseAskedTogether(t *testing.T) {
	w := newWorld()
	withRuns(w)
	w.together = []obj{{"ids": []any{"dup-1", "own-2"}, "question": "Both?"}}
	p := openApp(t, w, "review/own-2")
	p.loc(".group .each .ask.asked").expectAttr("data-id", "own-2")
	p.loc(".group .ask.asked .why .means").expectContains("Amass found signs that")
	p.noProblems()
}
