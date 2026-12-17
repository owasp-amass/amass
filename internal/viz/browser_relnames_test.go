// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"slices"
	"testing"
)

// hostingStoredView is a hosting view with each kind of line: stored
// relations, drawn by their own label and direction, and one line of the
// view's own (a network to the organization holding it).
func hostingStoredView(w *world) obj {
	return obj{"root": w.node("d1"),
		"nodes": []any{merged(w.node("d2"), obj{"layer": "name", "party": "Example Vendor", "stored": true}),
			merged(w.node("ip1"), obj{"layer": "address", "party": "Example Vendor", "stored": true}),
			merged(w.node("nb1"), obj{"layer": "network", "party": "Example Vendor", "stored": true}),
			merged(w.node("org2"), obj{"layer": "provider", "party": "Example Vendor", "stored": true})},
		"edges": []any{obj{"from": "d1", "to": "d2", "label": "node"},
			obj{"from": "d2", "to": "ip1", "label": "dns_record", "title": "dns_record (A or AAAA)"},
			obj{"from": "nb1", "to": "ip1", "label": "contains"},
			obj{"from": "nb1", "to": "org2", "label": "held_by", "derived": true,
				"title": "Netblock --registration--> IPNetRecord --registrant--> ContactRecord " +
					"--organization--> Organization"}},
		"layers": []any{"domain", "name", "address", "network", "provider"}, "parties": obj{"Example Vendor": 4}}
}

// The hosting view draws a stored relation as stored, and only its own
// line as derived, dashed, saying what it stands for.
func TestViewsHostingDrawsStoredRelationsAsStored(t *testing.T) {
	w := newWorld()
	w.answers["infrastructure"] = answerFunc(func(_ *call, w *world) any { return hostingStoredView(w) })
	p := open(t, w, "")

	p.details().role("button", "Where its names are hosted").first().click()
	p.loc("#fillNote").expectContains("Where acme.example's names are hosted")

	classes := func(id string) []string {
		var c []string
		p.call("edgeClasses", &c, id)
		return c
	}
	for _, id := range []string{"inf:d2:ip1:dns_record", "inf:nb1:ip1:contains"} {
		c := classes(id)
		if !slices.Contains(c, "hosting") || slices.Contains(c, "derived") {
			t.Errorf("the stored relation %s has classes %v", id, c)
		}
	}
	held := "inf:nb1:org2:held_by"
	if c := classes(held); !slices.Contains(c, "derived") {
		t.Errorf("the view's own line has classes %v", c)
	}

	// the view's own line is dashed, and says which stored relations it
	// stands for
	var style string
	p.eval(`document.getElementById('graph')._cyreg.cy.getElementById(`+jsString(held)+`).style('line-style')`,
		&style)
	if style != "dashed" {
		t.Errorf("the view's own line is %q", style)
	}
	var ok bool
	p.call("tapEdge", &ok, held)
	p.details().loc("h2").expectText("held_by")
	p.details().expectContains("Not one stored relation")
	p.details().expectContains("--registration--> IPNetRecord")

	// a stored relation says it is stored, as stored
	p.call("tapEdge", &ok, "inf:d2:ip1:dns_record")
	p.details().loc("h2").expectText("dns_record")
	p.details().expectContains("Stored as dns_record (A or AAAA), from www.acme.example to 198.51.100.7")
	p.noProblems()
}

// A tie of an organization to an address whose stored relations are drawn
// gets no "listed at" line of the view's own.
func TestAddressDrawnTieNeedsNoLineOfItsOwn(t *testing.T) {
	w := addressWorld()
	w.setNode("cr1", "ContactRecord", "https://www.acme.example/contact")
	w.answers["address"] = answerFunc(func(_ *call, w *world) any {
		v := addressView(w, false)
		v["nodes"] = append(v["nodes"].([]any), w.node("cr1"))
		v["edges"] = append(v["edges"].([]any),
			obj{"id": "e11", "from": "cr1", "to": "addr1", "label": "street_address"},
			obj{"id": "e12", "from": "cr1", "to": "org1", "label": "organization"})
		v["listed"] = []any{obj{"org": "org1", "via": "contact_record", "drawn": true,
			"sources": []any{"IRS-EO-BMF"}}}
		return v
	})
	p := open(t, w, "")

	p.details().role("button", "What is at this address").first().click()
	p.loc("#fillNote").expectContains("At 100 MAIN ST")
	var line map[string]string
	p.call("edgeData", &line, "at:org1:addr1")
	if line != nil {
		t.Errorf("a line of the view's own is drawn: %v", line)
	}
	for _, id := range []string{"e11", "e12"} {
		var c []string
		p.call("edgeClasses", &c, "rel:"+id)
		if c == nil {
			t.Errorf("the stored relation %s is not drawn", id)
		}
	}
	p.noProblems()
}
