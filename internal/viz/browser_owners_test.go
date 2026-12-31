// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"strings"
	"testing"
)

// lookedUp answers an owner lookup as the server does once the registry
// named the block's owner.
func lookedUp(c *call, w *world) any {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.own("nb1", "org2")
	w.own("ip1", "org2")
	id, _ := c.Body.(map[string]any)["id"].(string)
	return obj{"lookup": obj{"kind": "netblock", "value": "198.51.100.0/24", "finished": true},
		"asset": w.detail(id), "text": "The registration of 198.51.100.0/24 was looked up: it belongs to Example Vendor."}
}

func TestOwnerMissingSaysWhat(t *testing.T) {
	w := newWorld()
	p := open(t, w, "focus=nb1")

	owner := p.details().loc(".owner").first()
	owner.expectContains("Who it belongs to is not recorded.")
	owner.expectContains("The registration of 198.51.100.0/24 has not been looked up yet.")
	owner.expectContains("Reading the registration of the address block 198.51.100.0/24 would name it.")
	p.loc("#owners").expectContains("Not known")
	p.noProblems()
}

func TestOwnerLookUp(t *testing.T) {
	w := newWorld()
	w.answers["lookup"] = answerFunc(lookedUp)
	p := open(t, w, "focus=nb1")

	p.details().role("button", "Look up who holds it").first().click()
	p.details().loc(".lookedup").expectText(
		"The registration of 198.51.100.0/24 was looked up: it belongs to Example Vendor.")
	p.details().loc(".owner").first().expectContains("Belongs to Example Vendor")
	p.details().role("button", "Look up who holds it").expectCount(0)

	posts := w.called("lookup")
	if len(posts) != 1 {
		t.Fatalf("%d lookups were posted", len(posts))
	}
	if posts[0].Method != "POST" || !strings.Contains(posts[0].ContentType, "application/json") ||
		jsonOf(posts[0].Body) != `{"id":"nb1"}` {
		t.Errorf("the lookup posted %s %s %s", posts[0].Method, posts[0].ContentType, jsonOf(posts[0].Body))
	}
	// the address in the block had no owner either: it was asked about again
	p.loc("#owners").expectContains("Example Vendor")
	p.loc("#owners").expectNotContains("Not known")
	p.noProblems()
}

func TestOwnerLookUpFails(t *testing.T) {
	w := newWorld()
	w.answers["lookup"] = reply{502, obj{"error": "the engine did not start the lookup"}}
	p := open(t, w, "focus=nb1")

	button := p.details().role("button", "Look up who holds it").first()
	button.click()
	p.details().loc(".lookup").first().expectContains("The lookup failed: the engine did not start the lookup")
	button.expectEnabled()

	w.set("lookup", answerFunc(lookedUp))
	button.click()
	p.details().loc(".owner").first().expectContains("Belongs to Example Vendor")
}

func TestOwnerReadOnlyLinkOffersNoLookup(t *testing.T) {
	w := newWorld()
	w.review = obj{"can_decide": false, "reason": "read-only", "can_look_up": false,
		"look_up_reason": "This explorer was opened through a read-only connection."}
	p := open(t, w, "focus=nb1")

	lookup := p.details().loc(".lookup").first()
	lookup.expectContains("would name it.")
	p.details().role("button", "Look up who holds it").expectCount(0)
	lookup.expectAttr("title", "This explorer was opened through a read-only connection.")
	if n := len(w.called("lookup")); n != 0 {
		t.Errorf("%d lookups were posted", n)
	}
	p.noProblems()
}

func TestOwnerRangesAndWiderBlocksAreNotOwnership(t *testing.T) {
	w := newWorld()
	w.owners["nb1"] = obj{"owners": []any{obj{"org": w.org("org2"), "basis": "provider_range", "path": []any{}}}}
	w.owners["ip1"] = obj{"owners": []any{obj{"org": w.org("org2"), "basis": "covering_block",
		"path": []any{obj{"from": "198.51.100.7", "label": "inside", "to": "198.51.0.0/16"}}}}}
	w.hosting["d2"] = obj{"hosts": []any{obj{"org": w.org("org2"), "role": "cloud provider", "via": "198.51.100.7"}}}
	p := open(t, w, "focus=nb1")
	p.details().loc(".owner").first().expectContains(
		"Address space held by Example Vendor (in its published IP ranges)")

	p.load("focus=ip1")
	p.details().loc(".owner").first().expectContains(
		"Belongs to Example Vendor (registered for 198.51.0.0/16, which holds it)")

	p.load("focus=d2")
	owner := p.details().loc(".owner").first()
	owner.expectContains("Belongs to Acme Example")
	owner.loc(".hosts").first().expectContains("Hosted or run by")
	owner.loc(".hosts").first().expectContains("Cloud provider Example Vendor · 198.51.100.7")
}

func TestOwnerOperatorShowsItsRegistrantGroup(t *testing.T) {
	w := newWorld()
	w.setNode("org3", "Organization", "Acme Data Services")
	w.groups["org1"] = obj{
		"read": 26,
		"registrants": []any{obj{"organization": w.org("org2"), "networks": 14},
			obj{"organization": w.org("org3"), "networks": 12}},
		"contacts": []any{obj{"id": "c1", "type": "ContactRecord", "key": "https://rdap.example/registry/entity/ABUSE1-EX"}},
	}
	p := open(t, w, "focus=org1")

	group := p.details().loc(".registrants").first()
	group.expectContains("Its networks are registered to a group of organizations")
	group.expectContains("Example Vendor · 14 networks")
	group.expectContains("Acme Data Services · 12 networks")
	group.expectContains("Their registry records name the same contacts: ABUSE1-EX")
	group.expectContains("no relationship is recorded. 26 of its registered networks were read.")

	group.role("button", "Acme Data Services").first().click()
	p.details().loc("h2").expectText("Acme Data Services")
	p.details().expectNotContains("Its networks are registered to a group")
	p.expectHash("focus", "org1")
	for _, c := range w.allCalls() {
		if c.Method == "POST" && c.Request != "links" {
			t.Errorf("%s was posted", c.Request)
		}
	}
	p.noProblems()
}

// A link to an organization selects it, drawn if it was not, and leaves the
// focus where it is: Make focus moves it.
func TestOwnerLinksSelectAndLeaveTheFocus(t *testing.T) {
	w := newWorld()
	w.own("ip1", "org2")
	w.hosting["d1"] = obj{"hosts": []any{obj{"org": w.org("org2"), "role": "cloud provider", "via": "198.51.100.7"}}}
	p := open(t, w, "focus=d1")
	drawn := p.loc("#trail li")
	drawn.expectCount(1)

	stays := func(shown string) {
		t.Helper()
		p.details().loc("h2").expectText(shown)
		p.loc("#focus").expectContains("acme.example")
		p.expectHash("focus", "d1")
		drawn.expectCount(1)
	}
	p.details().loc(".hosts").first().role("button", "Example Vendor").first().click()
	stays("Example Vendor")
	p.loc("#owners").role("button", "Acme Example").first().click()
	stays("Acme Example")
	p.load("focus=d1")
	p.details().loc(".owner").first().role("button", "Acme Example").first().click()
	stays("Acme Example")

	p.details().role("button", "Make focus").first().click()
	p.loc("#focus").expectContains("Acme Example")
	p.expectHash("focus", "org1")
	p.noProblems()
}
