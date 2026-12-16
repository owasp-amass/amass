// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// attackPlan is a plan of two paths as the server writes it: one that
// reaches an outcome through vulnerable software, one that goes no further
// than a sign-in page.
func attackPlan(w *world) obj {
	return obj{
		"subject": w.node("d1"),
		"lenses": []any{obj{"lens": "exposure", "findings": 2}, obj{"lens": "vulns", "error": "no vulnerability data"},
			obj{"lens": "email", "truncated": true}},
		"findings": []any{obj{"lens": "exposure", "kind": "admin_panel"}, obj{"lens": "exposure", "kind": "remote_access"}},
		"states":   obj{"foothold": "has a foothold", "credentials": "holds credentials"},
		"outcomes": obj{"data": obj{"title": "reads the data"}},
		"steps": []any{
			obj{"rule": "exposed-admin-panel", "title": "Reach the admin panel", "group": "way_in", "likelihood": "high",
				"techniques": []any{obj{"id": "T1190", "name": "Exploit Public-Facing Application"}},
				"targets":    []any{obj{"id": "d2", "name": "www.acme.example", "type": "FQDN"}}},
			obj{"rule": "vulnerable-software", "title": "Exploit the service", "group": "moving_on", "likelihood": "medium",
				"techniques": []any{obj{"id": "T1210", "name": "Exploitation of Remote Services"}},
				"targets": []any{obj{"name": "Example Server 1.0", "type": "Product",
					"via": []any{obj{"id": "ip1", "name": "198.51.100.7", "type": "IPAddress"},
						obj{"name": "443/tcp", "type": "Service"}}}}},
			obj{"rule": "phishing-the-people", "title": "Phish the people", "group": "way_in", "likelihood": "low", "count": 3,
				"techniques": []any{obj{"id": "T1566", "name": "Phishing"}}, "targets": []any{}},
		},
		"paths": []any{
			obj{"id": "p1", "likelihood": "high", "summary": "Admin panel, then the vulnerable server", "complete": true,
				"outcome": "data", "steps": []any{0, 1}},
			obj{"id": "p2", "likelihood": "low", "summary": "Phishing for credentials", "complete": false,
				"ends": "credentials", "steps": []any{2}},
		},
		"fixes": []any{obj{"title": "Close the admin panel", "paths": 1, "fix": "put it behind the VPN", "step": 0}},
	}
}

// hasClass waits for the first element to have a class.
func (l *locator) expectClass(class string) {
	l.p.t.Helper()
	l.p.waitFor(func() (bool, string) {
		var ok bool
		l.run("hasClass", &ok, class)
		return ok, l.desc + " lacks the class " + class
	})
}

func TestOverlayAttackPaths(t *testing.T) {
	w := newWorld()
	w.answers["attack_paths"] = answerFunc(func(_ *call, w *world) any { return attackPlan(w) })
	p := open(t, w, "")

	p.overlay("Attack paths")
	p.loc("#ovAttack").check()
	p.loc("#attackNote").expectText(
		"2 paths of acme.example, from 2 findings · could not read: vulns · stopped early: email")
	paths := p.loc("#attackPaths li")
	paths.expectCount(2)
	paths.first().expectContains("High Admin panel, then the vulnerable server")
	paths.first().expectClass("on")
	p.loc("#attackFixes").expectContains("Close the admin panel breaks 1 path: put it behind the VPN")
	if got := w.called("attack_paths")[0].Query.Get("id"); got != "d1" {
		t.Errorf("the paths are of %q", got)
	}

	// the second path counts people and never names them
	paths.nth(1).role("button", "").first().click()
	paths.nth(1).expectClass("on")
	p.expectHash("ap", "1")
	p.expectHash("ov", "attack")
	p.noProblems()
}

func TestOverlayAttackPathsThatCannotBePlanned(t *testing.T) {
	w := newWorld()
	w.answers["attack_paths"] = reply{400, obj{"error": "attack paths are planned for an organization or a domain"}}
	p := open(t, w, "")

	p.overlay("Attack paths")
	p.loc("#ovAttack").check()
	p.loc("#attackNote").expectText("attack paths are planned for an organization or a domain")
}

func TestOverlayNoAttackPaths(t *testing.T) {
	w := newWorld()
	w.answers["attack_paths"] = answerFunc(func(_ *call, w *world) any {
		return merged(attackPlan(w), obj{"paths": []any{}, "fixes": []any{}, "findings": []any{}, "lenses": []any{}})
	})
	p := open(t, w, "")

	p.overlay("Attack paths")
	p.loc("#ovAttack").check()
	p.loc("#attackNote").expectText("No attack paths: the lenses found nothing the rules chain.")
	p.loc("#attackPaths li").expectCount(0)
	p.noProblems()
}

func TestOverlayTimeView(t *testing.T) {
	w := newWorld()
	iso := func(daysAgo int) string {
		return time.Now().Add(-time.Duration(daysAgo) * 24 * time.Hour).UTC().Format("2006-01-02T15:04:05.000Z")
	}
	w.node("d1")["created_at"], w.node("d1")["last_seen"] = iso(400), iso(1)
	w.node("d2")["created_at"], w.node("d2")["last_seen"] = iso(2), iso(1)
	p := open(t, w, "")

	p.openSection("Time")
	p.loc("#newSince").selectOption("7")
	p.loc("#timeNote").expectText("1 new")
	p.expectHash("new", "7")
	p.loc("#newSince").selectOption("")
	p.loc("#staleSince").selectOption("7")
	p.loc("#timeNote").expectText("0 not seen since")
	p.noProblems()
}

func TestOverlayHiddenTypeNarrowsTheSearch(t *testing.T) {
	w := newWorld()
	p := open(t, w, "")

	row := p.loc("#types li").hasText("FQDN").first()
	row.expectContains("2 / 2")
	row.role("checkbox", "").first().uncheck()
	p.expectHash("hide", "FQDN")
	p.loc("#search").fill("acme")
	p.waitFor(func() (bool, string) { return len(w.called("search")) > 0, "nothing was searched" })
	searches := w.called("search")
	types := strings.Split(searches[len(searches)-1].Query.Get("types"), ",")
	if slices.Contains(types, "FQDN") || !slices.Contains(types, "Organization") {
		t.Errorf("the search was for %v", types)
	}
	p.noProblems()
}

// catchDownloads keeps what the page offers as a download by name, in place
// of downloading it.
func catchDownloads(p *page) {
	p.call("catchDownloads", nil)
}

func downloads(p *page) []string {
	var d []string
	p.call("downloads", &d)
	return d
}

func TestOverlayExportPostsWhatIsDrawn(t *testing.T) {
	w := newWorld()
	w.answers["export"] = obj{"ok": true}
	p := open(t, w, "")
	p.waitFor(func() (bool, string) { return len(w.called("owners")) > 0, "no owners were asked for" })

	catchDownloads(p)
	p.menu("File")
	format := "gexf"
	p.loc(`[data-export="` + format + `"]`).click()
	p.waitFor(func() (bool, string) {
		d := downloads(p)
		return len(d) == 1 && d[0] == "amass-explorer."+format, "no amass-explorer file was offered"
	})

	post := w.called("export")[0]
	body, _ := post.Body.(map[string]any)
	if post.Method != "POST" || body["format"] != "gexf" {
		t.Fatalf("the export posted %s %v", post.Method, body["format"])
	}
	var ids []string
	owners := map[string]any{}
	for _, n := range body["nodes"].([]any) {
		m := n.(map[string]any)
		ids = append(ids, m["id"].(string))
		owners[m["id"].(string)] = m["owner"]
	}
	sort.Strings(ids)
	if strings.Join(ids, ",") != "d1,d2" || owners["d2"] != "Acme Example" {
		t.Errorf("the export posted the assets %v, owners %v", ids, owners)
	}
	if got := jsonOf(body["edges"]); got != `[{"from":"d1","kind":"","label":"node","to":"d2"}]` {
		t.Errorf("the export posted the relations %s", got)
	}
	p.noProblems()
}

func TestOverlayThreeDIsKeptInTheAddress(t *testing.T) {
	w := newWorld()
	p := open(t, w, "")

	p.menu("View")
	p.loc("#dims3").click()
	p.loc("#dims3").expectAttr("aria-pressed", "true")
	p.expectHash("dims", "3")
	p.menu("View")
	p.loc("#dims2").click()
	p.loc("#dims2").expectAttr("aria-pressed", "true")
	p.expectHash("dims", "")
	p.details().loc("h2").expectText("acme.example")
}

func TestOverlayPinnedAssetIsListed(t *testing.T) {
	w := newWorld()
	p := open(t, w, "")

	p.details().roleExact("button", "Pin").first().click()
	p.details().role("button", "Unpin").first().expectVisible()
	p.menu("Go")
	p.loc("#pins").expectContains("acme.example")
	p.details().role("button", "Unpin").first().click()
	p.loc("#pins").expectNotContains("acme.example")
	p.noProblems()
}

// networkSignals is the related-networks view as the server writes it: one
// block a strong signal ties to the organization, one left for review.
func networkSignals(w *world) obj {
	return obj{
		"org":       w.node("org1"),
		"decisions": obj{"expand": 1, "review": 1},
		"findings": []any{
			obj{"id": "nb1", "name": "198.51.100.0/24", "type": "Netblock", "decision": "expand", "score": 90,
				"signals": []any{obj{"id": "registered-to-organization", "title": "Registered to the organization",
					"strength": "strong"}},
				"nodes": []any{w.node("ip1")}, "edges": []any{obj{"id": "e3", "from": "nb1", "to": "ip1", "label": "contains"}},
				"notes": []any{}},
			obj{"name": "203.0.113.0/24", "type": "Netblock", "decision": "review", "score": 40,
				"signals": []any{obj{"id": "reverse-dns", "title": "Reverse DNS names its domain", "strength": "supporting"}},
				"nodes":   []any{}, "edges": []any{}, "notes": []any{"one supporting signal"}},
		},
	}
}

func TestOverlaySignalsByDecision(t *testing.T) {
	w := newWorld()
	w.answers["signals"] = answerFunc(func(_ *call, w *world) any { return networkSignals(w) })
	p := open(t, w, "")

	p.overlay("Signals")
	p.loc("#sigNetworks").check()
	legend := p.loc("#rings")
	legend.loc("li.head").first().expectTextRe(`Related networks of Acme Example\s*2`)
	legend.expectContains("A strong signal: add to scope")
	legend.loc("li").hasText("A strong signal: add to scope").first().loc(".count").expectText("1")
	legend.loc("li").hasText("Needs review by a person").first().loc(".count").expectText("1")
	p.loc("#corrNote").expectText("")
	c := w.called("signals")[0]
	if c.Query.Get("id") != "d1" || c.Query.Get("family") != "networks" {
		t.Errorf("the signals asked for %v", c.Query)
	}
	p.expectHash("ov", "networks")

	// lighting a decision and clearing it leaves the page working
	legend.loc("li").hasText("Needs review by a person").first().click()
	p.press("Escape")

	p.loc("#sigNetworks").uncheck()
	legend.loc("li").expectCount(0)
	p.expectHash("ov", "")
	p.noProblems()
}

func TestOverlaySignalsThatCannotBeRead(t *testing.T) {
	w := newWorld()
	w.answers["signals"] = reply{400, obj{"error": "the asset has no organization"}}
	p := open(t, w, "")

	p.overlay("Signals")
	p.loc("#ovCorrelation").check()
	p.loc("#corrNote").expectText("Related domains: the asset has no organization")
}

func TestOverlaysAreDrawnAgainOnAReload(t *testing.T) {
	w := newWorld()
	w.answers["signals"] = answerFunc(func(_ *call, w *world) any { return networkSignals(w) })
	w.answers["attack_paths"] = answerFunc(func(_ *call, w *world) any { return attackPlan(w) })
	p := open(t, w, "focus=d1&ov=networks,attack&ap=1")

	p.loc("#sigNetworks").expectChecked(true)
	p.loc("#ovAttack").expectChecked(true)
	// each window opens again with what it draws; the review window does not
	p.loc("#signalsWin").expectVisible()
	p.loc("#attackWin").expectVisible()
	p.loc("#reviewWin").expectHidden()
	p.loc("#rings li.head").first().expectContains("Related networks of Acme Example")
	p.loc("#attackPaths li").nth(1).expectClass("on")
	p.noProblems()
}
