// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"testing"
)

// withFit is a question about how two organizations relate, with the
// answers it takes.
func withFit(w *world) {
	withProposals(w)
	w.proposals[0]["kind"] = "org_fit"
	w.proposals[0]["question"] = "How does Example Vendor relate to Acme Example?"
	w.proposals = w.proposals[:1]
	w.answers["proposal"] = answerFunc(func(c *call, _ *world) any {
		answer := func(as, says string, best, turned bool) obj {
			return obj{"as": as, "says": says, "hint": "When it is so.", "does": "Recorded: " + says, "best": best, "turned": turned}
		}
		return obj{"id": c.Query.Get("id"), "status": "proposed", "text": "the record", "plain": obj{
			"means": "Only a person can say how they relate.", "asks": "How does Example Vendor relate to Acme Example?", "approve": "Merged.", "reject": "Nothing will be recorded.",
			"notes": []any{"If they are the same, these are merged with it: Acme."},
			"answers": []any{answer("same", "They are the same organization", false, false),
				answer("part", "It is a part of Acme Example", true, false), answer("has_part", "Acme Example is a part of it", false, true),
				answer("affiliate", "It is affiliated with Acme Example", false, false),
				obj{"says": "They are not related", "hint": "Nothing is recorded.", "does": "Nothing will be recorded."}}}}
	})
}

// lastDecision is the last decision a page posted.
func lastDecision(p *page, w *world) map[string]any {
	p.t.Helper()
	p.waitFor(func() (bool, string) { return len(w.called("decide")) > 0, "nothing was decided" })
	posted := w.called("decide")
	list, _ := posted[len(posted)-1].Body.(map[string]any)["decisions"].([]any)
	return list[0].(map[string]any)
}

// The Review page asks how two organizations relate, with the answer that
// fits chosen, and the two can be turned around.
func TestReviewAsksHowOrganizationsRelate(t *testing.T) {
	w := newWorld()
	withRuns(w)
	withFit(w)
	p := openApp(t, w, "review")
	p.loc("#page").expectContains("How two organizations relate")
	p.loc(".fits .fit").expectCount(4)
	p.loc(".fits .fit.on").expectContains("It is a part of Acme Example")
	p.loc(".turn").click()
	p.loc(".fits .fit.on").expectContains("Acme Example is a part of it")
	p.loc(".turn").click()
	p.loc(".fits .fit").nth(0).click()
	p.loc("#page").expectContains("these are merged with it: Acme.")
	p.loc(".fits .fit").nth(1).click()
	p.loc("#page").role("button", "Continue…").click()
	p.loc("#ask").expectContains("Recorded: It is a part of Acme Example")
	p.loc("#askYes").click()
	if d := lastDecision(p, w); d["decision"] != "approve" || d["as"] != "part" || d["id"] != "dup-1" {
		t.Errorf("decided %v", d)
	}
	p.noProblems()
}

// Not related is a rejection.
func TestReviewSaysNotRelated(t *testing.T) {
	w := newWorld()
	withRuns(w)
	withFit(w)
	p := openApp(t, w, "review")
	p.loc(".fits .fit").nth(3).click()
	p.loc("#page").role("button", "Continue…").click()
	p.loc("#ask").expectContains("Nothing will be recorded.")
	p.loc("#askYes").click()
	if d := lastDecision(p, w); d["decision"] != "reject" || d["as"] != nil {
		t.Errorf("decided %v", d)
	}
	p.noProblems()
}

// relatedWorld gives the organization org1 other names, a part and a
// question that waits.
func relatedWorld() *world {
	w := newWorld()
	withFit(w)
	w.answers["review"] = obj{"can_decide": true}
	w.answers["asset"] = answerFunc(func(c *call, w *world) any {
		w.mu.Lock()
		defer w.mu.Unlock()
		d := w.detail(c.Query.Get("id"))
		if c.Query.Get("id") == "org1" {
			d["organizations"] = obj{"names": []any{"Acme", "Acme Trading"}, "groups": []any{obj{"fit": "has_part",
				"organizations": []any{obj{"id": "org2", "label": "Example Vendor"}}}}}
			d["asked"] = []any{obj{"id": "org2", "label": "Example Vendor", "proposal": "dup-1"}}
		}
		return d
	})
	return w
}

// An organization's details give its other names, and its related
// organizations one click away.
func TestDetailsGiveRelatedOrganizations(t *testing.T) {
	w := relatedWorld()
	p := open(t, w, "focus=org1")
	d := p.details()
	d.expectContains("Also known as")
	d.expectContains("Acme Trading")
	d.expectContains("Its parts")
	d.loc(".related dd").nth(0).role("button", "Example Vendor").click()
	d.loc("h2").expectText("Example Vendor")
	p.noProblems()
}

// A question that waits is answered from the details.
func TestDetailsAnswerWaitingQuestion(t *testing.T) {
	w := relatedWorld()
	p := open(t, w, "focus=org1")
	d := p.details()
	d.loc(".related dd").nth(1).role("button", "Example Vendor").click()
	d.expectContains("How does Example Vendor relate to Acme Example?")
	d.role("button", "Continue…").click()
	d.expectContains("Recorded: It is a part of Acme Example")
	d.role("button", "Confirm").click()
	if got := lastDecision(p, w); got["id"] != "dup-1" || got["as"] != "part" {
		t.Errorf("decided %v", got)
	}
	p.noProblems()
}

// Two organizations Amass never asked about are related by hand.
func TestRelateOrganizationsByHand(t *testing.T) {
	w := relatedWorld()
	p := open(t, w, "focus=org1")
	d := p.details()
	d.role("button", "Relate to another organization…").click()
	p.loc("#otherOrg").fill("vendor")
	p.loc("ul.orgpick").role("button", "Example Vendor").click()
	d.role("button", "Continue…").click()
	d.role("button", "Confirm").click()
	if got := lastDecision(p, w); got["id"] != "pair-org1-org2" || got["as"] != "part" {
		t.Errorf("decided %v", got)
	}
	d.expectContains("Recorded")
	p.noProblems()
}

// A link that only reads shows the related organizations and offers no way
// to change them.
func TestReadOnlyLinkRelatesNothing(t *testing.T) {
	w := relatedWorld()
	w.answers["review"] = obj{"can_decide": false, "reason": "This link is read-only."}
	p := open(t, w, "focus=org1")
	p.details().expectContains("Also known as")
	p.details().expectNotContains("Relate to another organization")
	p.noProblems()
}
