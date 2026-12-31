// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"fmt"
	"testing"
)

// merged is n with the fields of more added.
func merged(n obj, more obj) obj {
	out := obj{}
	for k, v := range n {
		out[k] = v
	}
	for k, v := range more {
		out[k] = v
	}
	return out
}

func hostingView(w *world) obj {
	return obj{"root": w.node("d1"),
		"nodes": []any{merged(w.node("d2"), obj{"layer": "name", "party": "Example Vendor", "stored": true}),
			merged(w.node("ip1"), obj{"layer": "address", "party": "Example Vendor", "stored": true})},
		"edges":  []any{obj{"from": "d1", "to": "d2", "label": "node"}, obj{"from": "d2", "to": "ip1", "label": "dns_record"}},
		"layers": []any{"domain", "name", "address"}, "parties": obj{"Example Vendor": 2}}
}

func TestViewsAreInDetailsAndTheGoMenu(t *testing.T) {
	w := newWorld()
	p := open(t, w, "")

	for _, name := range []string{"What it controls", "Hosting"} {
		p.details().role("button", name).expectCount(1)
		p.loc("#panel").role("button", name).expectCount(0)
	}
	p.loc("#footprint, #infrastructure").expectCount(0)
	p.loc("#viewKey").expectHidden()
	p.menu("Go")
	p.loc("#goTarget").expectText("acme.example")
	p.loc("#goFootprint").expectEnabled()
	p.loc("#goHosting").expectEnabled()
}

func TestViewsHostingDrawsWithItsKey(t *testing.T) {
	w := newWorld()
	w.answers["infrastructure"] = answerFunc(func(_ *call, w *world) any { return hostingView(w) })
	p := open(t, w, "")

	p.details().role("button", "Hosting").first().click()
	p.loc("#fillNote").expectText("Where acme.example's names are hosted: 2 assets")
	p.loc("#viewKey").expectVisible()
	p.loc("#partyBox").expectVisible()
	p.loc("#parties").expectContains("Example Vendor")
	p.loc("#fillNote").expectInViewport()
	if got := w.called("infrastructure")[0].Query.Get("id"); got != "d1" {
		t.Errorf("the view is of %q", got)
	}
	p.expectHash("fill", "infrastructure")
	p.noProblems()
}

// A domain with many names is drawn as a block of rows, not as one line too
// long to read, and each layer stays below the one before it.
func TestViewsHostingWrapsAWideLayer(t *testing.T) {
	w := newWorld()
	w.answers["infrastructure"] = answerFunc(func(_ *call, w *world) any {
		v := hostingView(w)
		nodes := v["nodes"].([]any)
		for i := range 60 {
			id, name := fmt.Sprintf("n%d", i), fmt.Sprintf("host%d.acme.example", i)
			w.setNode(id, "FQDN", name)
			nodes = append(nodes, merged(w.node(id), obj{"layer": "name", "party": "Example Vendor", "stored": true}))
		}
		v["nodes"] = nodes
		return v
	})
	p := open(t, w, "")
	p.details().role("button", "Hosting").first().click()
	p.loc("#fillNote").expectContains("62 assets")

	var got struct {
		Rows, Wide int
		Below      bool
	}
	p.waitFor(func() (bool, string) {
		p.eval(`(() => {
			const cy = document.getElementById('graph')._cyreg.cy;
			const ys = cy.nodes('[layer = "name"]').toArray().map((n) => Math.round(n.position('y')));
			const rows = new Map();
			ys.forEach((y) => rows.set(y, (rows.get(y) || 0) + 1));
			return { Rows: rows.size, Wide: Math.max(...rows.values()),
				Below: cy.getElementById('ip1').position('y') > Math.max(...ys) };
		})()`, &got)
		return got.Rows == 4 && got.Wide == 16 && got.Below, fmt.Sprintf("61 names are drawn as %+v", got)
	})
	p.noProblems()
}

func TestViewsAreOfTheAssetWhoseDetailsAreOpen(t *testing.T) {
	w := newWorld()
	w.answers["infrastructure"] = answerFunc(func(_ *call, w *world) any {
		v := hostingView(w)
		v["root"] = w.node("d2")
		v["nodes"] = []any{merged(w.node("ip1"), obj{"layer": "address", "party": "Acme Example", "stored": true})}
		v["edges"] = []any{obj{"from": "d2", "to": "ip1", "label": "dns_record"}}
		v["parties"] = obj{"Acme Example": 1}
		return v
	})
	p := open(t, w, "")

	p.details().loc(".drawnrels").role("button", "www.acme.example").first().click()
	p.details().loc("table").first().role("button", "www.acme.example").first().click()
	p.details().loc("h2").expectText("www.acme.example")
	p.details().role("button", "Hosting").first().click()
	p.loc("#fillNote").expectContains("Where www.acme.example's names are hosted")
	if got := w.called("infrastructure")[0].Query.Get("id"); got != "d2" {
		t.Errorf("the view is of %q", got)
	}
}

func TestViewsFootprintHidesTheHostingKey(t *testing.T) {
	w := newWorld()
	w.answers["footprint"] = answerFunc(func(_ *call, w *world) any {
		return obj{"root": w.node("d1"), "nodes": []any{w.node("d2"), w.node("ip1")},
			"edges": []any{w.edgeObj(w.edges[0]), w.edgeObj(w.edges[1])}, "total": 2}
	})
	p := open(t, w, "")

	p.details().role("button", "What it controls").first().click()
	p.loc("#fillNote").expectText("What acme.example controls: 2 of 2 assets shown")
	p.loc("#viewKey").expectVisible()
	p.loc("#partyBox").expectHidden()

	// Make focus leaves the view, and its key goes with it
	p.loc("#menubar .mtop").hasText("Go").first().click()
	p.loc("#trail").role("button", "acme.example").first().click()
	p.loc("#viewKey").expectHidden()
	p.noProblems()
}

func TestViewsUnreadableViewIsReported(t *testing.T) {
	w := newWorld()
	w.answers["infrastructure"] = reply{500, obj{"error": "the lens did not finish"}}
	p := open(t, w, "")

	p.details().role("button", "Hosting").first().click()
	p.details().loc(".error").expectText("the lens did not finish")
	p.loc("#fillNote").expectText("")
}

// addressWorld starts at a made-up street address with its position and an
// organization listed at it.
func addressWorld() *world {
	w := newWorld()
	w.setNode("addr1", "StreetAddress", "100 MAIN ST, ANYTOWN, NY 13500, US")
	w.setNode("geo1", "GeoLocation", "43.10000,-75.20000")
	w.setNode("url1", "URL", "https://www.acme.example/")
	w.edge("e9", "addr1", "geolocation", "geo1")
	w.start = "addr1"
	return w
}

func addressView(w *world, shared bool) obj {
	org := obj{"id": "org1", "name": "Acme Example", "via": "contact_record", "domains": []any{},
		"sources":     []any{"IRS-EO-BMF", "Overture-Places"},
		"identifiers": []any{obj{"type": "EIN", "id": "99-0000001"}},
		"websites": []any{obj{"id": "url1", "url": "https://www.acme.example/", "host": "www.acme.example",
			"page": "website listed for the place in Overture Maps"}}}
	total := 1
	if shared {
		total = 11
	}
	return obj{"root": w.node("addr1"), "nodes": []any{w.node("geo1"), w.node("org1"), w.node("url1")},
		"edges": []any{obj{"id": "e9", "from": "addr1", "to": "geo1", "label": "geolocation"},
			obj{"id": "e10", "from": "org1", "to": "url1", "label": "website"}},
		"listed": []any{obj{"org": "org1", "via": "contact_record", "sources": org["sources"]}},
		"view": obj{"address": "100 MAIN ST, ANYTOWN, NY 13500, US", "shared": shared, "shared_limit": 10,
			"total": total, "organizations": []any{org},
			"position": obj{"id": "geo1", "latitude": 43.1, "longitude": -75.2, "sources": []any{"Census-Geocoder"}}}}
}

func TestAddressOfferedForAStreetAddress(t *testing.T) {
	w := addressWorld()
	p := open(t, w, "")

	p.details().role("button", "At this address").expectCount(1)
	p.menu("Go")
	p.loc("#goAddress").expectEnabled()
	p.noProblems()
}

func TestAddressNotOfferedForAnotherAsset(t *testing.T) {
	w := newWorld()
	p := open(t, w, "")

	p.details().role("button", "At this address").expectCount(0)
	p.menu("Go")
	p.loc("#goAddress").expectDisabled()
}

func TestAddressDrawsWhatIsListedAtIt(t *testing.T) {
	w := addressWorld()
	w.answers["address"] = answerFunc(func(_ *call, w *world) any { return addressView(w, false) })
	p := open(t, w, "")

	p.details().role("button", "At this address").first().click()
	p.loc("#fillNote").expectText("At 100 MAIN ST, ANYTOWN, NY 13500, US: 1 organization. " +
		"On the map at 43.10000, -75.20000 (Census-Geocoder)")
	p.loc("#viewKey").expectVisible()
	p.loc("#partyBox").expectHidden()
	list := p.loc("#addressList")
	list.expectContains("Acme Example")
	list.expectContains("listed by IRS-EO-BMF, Overture-Places")
	list.expectContains("EIN 99-0000001")
	list.expectContains("www.acme.example (listed; a candidate only)")
	if got := w.called("address")[0].Query.Get("id"); got != "addr1" {
		t.Errorf("the view is of %q", got)
	}
	p.expectHash("fill", "address")

	// the organization is drawn tied to the address by the view's own line
	var line map[string]string
	p.call("edgeData", &line, "at:org1:addr1")
	if line["label"] != "listed at" || line["sources"] != "IRS-EO-BMF, Overture-Places" {
		t.Errorf("the line to the address is %v", line)
	}

	list.getText("Acme Example").first().click()
	p.details().loc("h2").expectText("Acme Example")
	p.noProblems()
}

func TestAddressSharedSaysSo(t *testing.T) {
	w := addressWorld()
	w.answers["address"] = answerFunc(func(_ *call, w *world) any { return addressView(w, true) })
	p := open(t, w, "")

	p.details().role("button", "At this address").first().click()
	p.loc("#fillNote").expectContains("A shared address: more than 10 organizations are tied to " +
		"it, so none is taken as based there and their domains are not weighed")
	p.loc("#addressBox").expectVisible()

	p.loc("#menubar .mtop").hasText("Go").first().click()
	p.loc("#trail").role("button", "100 MAIN ST, ANYTOWN, NY 13500, US").first().click()
	p.loc("#viewKey").expectHidden()
	p.loc("#addressBox").expectHidden()
}

func TestAddressViewOpensAgainFromTheLink(t *testing.T) {
	w := addressWorld()
	w.answers["address"] = answerFunc(func(_ *call, w *world) any { return addressView(w, false) })
	p := open(t, w, "fill=address")

	p.loc("#fillNote").expectContains("At 100 MAIN ST, ANYTOWN, NY 13500, US: 1 organization")
	p.noProblems()
}

// With more hosted names than the drawing holds, every network stays, with
// what it leads to, and has a group of its other addresses to open.
func TestViewsHostingKeepsTheNetworks(t *testing.T) {
	w := newWorld()
	w.setNode("as1", "AutonomousSystem", "AS64500")
	w.answers["infrastructure"] = answerFunc(func(c *call, w *world) any {
		v := hostingStoredView(w)
		nodes, edges := v["nodes"].([]any), v["edges"].([]any)
		// the networks come first, as the first names lead to them
		nodes[2] = merged(nodes[2].(obj), obj{"addresses": 1200, "more": 1150})
		nodes = append(nodes, merged(w.node("as1"), obj{"layer": "autonomous_system", "stored": true}))
		edges = append(edges, obj{"from": "as1", "to": "nb1", "label": "announces"})
		for i := len(nodes); i < atoi(c.Query.Get("limit"))-1; i++ {
			id, name := fmt.Sprintf("n%d", i), fmt.Sprintf("host%d.acme.example", i)
			w.setNode(id, "FQDN", name)
			nodes = append(nodes, merged(w.node(id), obj{"layer": "name", "party": "Example Vendor", "stored": true}))
		}
		v["nodes"], v["edges"], v["names"], v["drawn_names"] = nodes, edges, 1300, 95
		return v
	})
	p := open(t, w, "limit=100")
	p.details().role("button", "Hosting").first().click()
	p.loc("#fillNote").expectContains("for 95 of its 1,300 names, with every network they are in")

	have := func(js string) bool {
		var ok bool
		p.eval("(() => { const cy = document.getElementById('graph')._cyreg.cy; return "+js+"; })()", &ok)
		return ok
	}
	for _, id := range []string{"d1", "nb1", "as1", "org2"} {
		if !have("cy.getElementById('" + id + "').nonempty()") {
			t.Errorf("%s was left out", id)
		}
	}
	if !have("cy.getElementById('group:nb1:IPAddress').data('display') === '1,150 IPAddress'") {
		t.Error("the network has no group of its other addresses")
	}
	if !have("cy.getElementById('group:nb1:IPAddress').position('y') === cy.getElementById('ip1').position('y')") {
		t.Error("the group is not in the row of the addresses")
	}

	// what is brought in later takes the place of names, not of networks
	have("!!cy.getElementById('org2').emit('dbltap')")
	p.waitFor(func() (bool, string) { return len(w.called("neighbors")) > 0, "nothing was brought in" })
	for _, id := range []string{"d1", "nb1", "as1"} {
		if !have("cy.getElementById('" + id + "').nonempty()") {
			t.Errorf("%s left before the names did", id)
		}
	}
	p.noProblems()
}

// A network with more addresses than one read gives keeps the count of its
// group as pages of it are opened.
func TestGroupOfMoreThanAReadKeepsItsCount(t *testing.T) {
	w := newWorld()
	w.answers["infrastructure"] = answerFunc(func(_ *call, w *world) any {
		v := hostingStoredView(w)
		nodes := v["nodes"].([]any)
		nodes[2] = merged(nodes[2].(obj), obj{"addresses": 11402, "more": 11400})
		return v
	})
	p := open(t, w, "")
	p.details().role("button", "Hosting").first().click()
	p.loc("#fillNote").expectContains("names are hosted")

	w.mu.Lock()
	page := obj{"focus": w.node("nb1"), "edges": []any{}, "total": 5000, "next": 50, "capped": true,
		"by_type": obj{"IPAddress": 5000}, "by_label": obj{"out:contains": 5000}}
	var nodes []any
	for i := range 50 {
		nodes = append(nodes, obj{"id": fmt.Sprintf("more%d", i), "type": "IPAddress", "label": fmt.Sprintf("198.51.100.%d", 100+i)})
	}
	page["nodes"] = nodes
	w.answers["neighbors"] = page
	w.mu.Unlock()
	p.waitFor(func() (bool, string) {
		var display string
		p.eval(`(() => { const group = () => document.getElementById('graph')._cyreg.cy.getElementById('group:nb1:IPAddress');
			if (!group().data('opened')) { group().data('opened', 1); group().emit('dbltap'); } return group().data('display'); })()`, &display)
		return display == "11,350 more IPAddress", "the group says " + display
	})
	p.noProblems()
}

// The view's key does not lie over the drawing it describes.
func TestViewsAreFramedClearOfTheKey(t *testing.T) {
	w := newWorld()
	w.answers["infrastructure"] = answerFunc(func(_ *call, w *world) any {
		v := hostingStoredView(w)
		nodes := v["nodes"].([]any)
		for i := range 300 {
			id, name := fmt.Sprintf("n%d", i), fmt.Sprintf("host%d.acme.example", i)
			w.setNode(id, "FQDN", name)
			nodes = append(nodes, merged(w.node(id), obj{"layer": "name", "party": "Example Vendor", "stored": true}))
		}
		parties := obj{}
		for i := range 9 {
			parties[fmt.Sprintf("Example Vendor %d", i)] = 300 - i
		}
		v["nodes"], v["parties"] = nodes, parties
		return v
	})
	p := open(t, w, "")
	p.details().role("button", "Hosting").first().click()
	p.loc("#parties").expectContains("Example Vendor 8")
	p.waitFor(func() (bool, string) {
		// also while the first arrangement still moved
		var at struct{ Top, Bottom, Key, Left, Right, Wide float64 }
		p.eval(`(() => { const g = document.getElementById('graph'); const b = g._cyreg.cy.elements().renderedBoundingBox();
			return { Top: b.y1, Bottom: b.y2, Left: b.x1, Right: b.x2, Wide: g.clientWidth, Key: document.getElementById('viewKey').getBoundingClientRect().top - g.getBoundingClientRect().top }; })()`, &at)
		return at.Top >= 0 && at.Bottom <= at.Key && at.Left >= 0 && at.Right <= at.Wide, fmt.Sprintf("the drawing is at %+v", at)
	})
	p.noProblems()
}
