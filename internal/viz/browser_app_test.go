// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// theRun is the enumeration that runs in withRuns' world.
const theRun = "11111111-1111-4111-8111-111111111111"

// withRuns gives the world an enumeration that runs, one that finished, a
// watch, and the tools the pages call.
func withRuns(w *world) {
	now := time.Now().UTC()
	at := func(ago time.Duration) string { return now.Add(-ago).Format(time.RFC3339) }
	running := obj{"run_id": theRun, "target": "acme.example", "mode": "active", "expand": true, "state": "running",
		"started_at": at(38 * time.Minute), "work_items_completed": 2502, "work_items_total": 3953}
	finished := obj{"run_id": "22222222-2222-4222-8222-222222222222", "target": "example.org", "mode": "passive",
		"state": "finished", "started_at": at(50 * time.Hour), "ended_at": at(49 * time.Hour),
		"work_items_completed": 900, "work_items_total": 900}
	runs := []any{running, finished}
	withProposals(w)
	w.proposals[0]["question"] = "Merge Acme Example into Example Vendor?"
	w.proposals[1]["question"] = "Does 198.51.100.0/24 belong to Acme Example?"
	w.answers["dashboard"] = answerFunc(func(_ *call, w *world) any {
		w.mu.Lock()
		defer w.mu.Unlock()
		live := []any{}
		if running["state"] == "running" {
			live = append(live, running)
		}
		return obj{"access": obj{"operator": true, "expires": now.Add(7 * time.Hour).Format(time.RFC3339)},
			"pending": len(w.proposals), "watches": 1, "running": live,
			"targets": []any{
				obj{"target": "acme.example", "id": "d1", "organization": "Acme Corporation", "last": running, "pending": 2, "names": obj{"total": 1310, "new": 312}},
				obj{"target": "example.org", "id": "d2", "last": finished, "pending": 0, "every_hours": 24,
					"names": obj{"total": 932, "new": 0}},
			},
			"newest": []any{obj{"id": "d2", "name": "www.acme.example", "stored_at": at(12 * time.Second),
				"target": "acme.example"}}}
	})
	names := []any{}
	for i := range 40 {
		names = append(names, obj{"id": fmt.Sprintf("n%d", i), "label": fmt.Sprintf("host%d.example.org", i)})
	}
	w.answers["run_changes"] = obj{"target": "example.org", "owners": []any{"Example Institute"}, "known": 900,
		"new": []any{obj{"type": "FQDN", "count": 41, "items": names},
			obj{"type": "URL", "count": 1, "items": []any{obj{"id": "u1", "label": "https://www.example.org/"}}},
			obj{"type": "AutonomousSystem", "count": 1, "items": []any{obj{"id": "as1", "label": "64500"}}}},
		"gone": []any{obj{"type": "IPAddress", "count": 1, "items": []any{obj{"id": "ip1", "label": "198.51.100.7",
			"last_seen": at(100 * time.Hour)}}}},
		"relations": []any{obj{"purpose": "dns", "count": 1, "items": []any{obj{"from": obj{"id": "d2",
			"label": "www.example.org"}, "label": "dns_record", "to": obj{"id": "ip1", "label": "198.51.100.7"}}}}},
		"gone_relations": []any{},
		"answers":        []any{obj{"url": "https://www.example.org/", "status": "200 -> 301", "lost": []any{"HSTS"}}}}
	w.answers["names_by_run"] = obj{"runs": []any{}}
	w.answers["run_found"] = obj{"names": 312, "addresses": 88, "latest": []any{
		obj{"id": "d2", "name": "www.acme.example", "stored_at": at(12 * time.Second)}}}
	w.answers["sources"] = obj{"can_add": true, "sources": []any{obj{"name": "Censys", "from": []any{}},
		obj{"name": "Shodan", "from": []any{"shared"}}}}
	w.answers["run_scope"] = obj{"waiting": []any{obj{"id": "own-2", "question": "Is 203.0.113.0/24 part of Acme Example?"}}, "counts": obj{"FQDN": 1, "Netblock": 1, "Organization": 2}, "entries": []any{
		obj{"type": "FQDN", "value": "acme.example", "named": true},
		obj{"type": "Netblock", "value": "198.51.100.0/24", "expansion": "hdom-7", "org": "Acme Example",
			"confidence": 96, "signals": []any{"registered to it"}},
	}}
	plan := func(a map[string]any) obj {
		return obj{"id": "plan-1", "mode": a["mode"], "scope_type": "domain", "scope_value": a["target"],
			"expand": a["expand"], "target": obj{"value": a["target"]}}
	}
	w.answers["tool"] = answerFunc(func(c *call, w *world) any {
		w.mu.Lock()
		defer w.mu.Unlock()
		body := c.Body.(map[string]any)
		args, _ := body["args"].(map[string]any)
		switch name := body["tool"]; name {
		case "plan_enumeration":
			if args["target"] == "nowhere" {
				return reply{422, obj{"error": "cannot enumerate this target: nowhere is not a domain"}}
			}
			return obj{"result": obj{"plan": plan(args)}}
		case "start_enumeration", "watch_target":
			if body["confirm"] != "digest" {
				effects := "Queries data sources. No hosts are contacted."
				if args["mode"] == "active" {
					effects = "Queries data sources. In addition, connects to the target's hosts on the configured ports."
				}
				return obj{"question": "Start " + map[any]string{"active": "an ", "passive": "a "}[args["mode"]] +
					strings.ToUpper(args["mode"].(string)) + " enumeration of domain " +
					args["target"].(string) + "?\n\n" + effects, "confirm": "digest"}
			}
			if name == "watch_target" {
				return obj{"result": obj{"watch": obj{"id": "w2"}}}
			}
			return obj{"result": obj{"run": obj{"id": theRun}}}
		case "enumeration_status":
			if args["run_id"] == nil {
				return obj{"result": obj{"runs": runs}}
			}
			r := running
			if args["run_id"] != theRun {
				r = finished
			}
			out := obj{"run": obj{"id": r["run_id"], "state": r["state"], "started_at": r["started_at"],
				"ended_at": r["ended_at"], "work_items_completed": r["work_items_completed"],
				"work_items_total": r["work_items_total"], "activity": obj{"documents_read": 91},
				"unanswered_sources": []any{"DNSRepo"}, "approved_by": "mcp:web (confirmed in the web interface)",
				"plan": plan(map[string]any{"mode": r["mode"], "target": r["target"], "expand": true})},
				"pending_proposals": obj{"total": 2}}
			if r["state"] != "running" {
				out["changes_since_start"] = "41 host names are new."
			}
			return obj{"result": out}
		case "stop_enumeration":
			running["state"] = "stopped"
			running["ended_at"] = at(0)
			return obj{"result": obj{"run": obj{"id": theRun}}}
		case "list_watches":
			return obj{"result": obj{"watches": []any{obj{"id": "w1", "interval": int64(24 * time.Hour),
				"plan": plan(map[string]any{"mode": "passive", "target": "example.org"}), "next_run_at": now.Add(3 * time.Hour).Format(time.RFC3339),
				"last_run_id": finished["run_id"], "last_run_at": finished["started_at"], "changes": "41 host names are new."}}}}
		case "stop_watch":
			return obj{"result": obj{}}
		}
		return reply{404, obj{"error": "no such tool"}}
	})
}

// tools returns the arguments of each call of one tool.
func (w *world) tools(name string) []map[string]any {
	var out []map[string]any
	for _, c := range w.called("tool") {
		if body := c.Body.(map[string]any); body["tool"] == name {
			body["args"].(map[string]any)["confirm"] = body["confirm"]
			out = append(out, body["args"].(map[string]any))
		}
	}
	return out
}

func TestAppDashboard(t *testing.T) {
	w := newWorld()
	withRuns(w)
	p := openApp(t, w, "dashboard")
	page := p.loc("#page")
	page.loc(".run").expectContains("2,502 of 3,953 items done")
	page.loc("#targets tbody tr").expectCount(2)
	page.loc("#targets tbody tr").nth(0).expectContains("1,310")
	page.loc("#targets tbody tr").nth(0).expectContains("+312")
	page.loc("#targets tbody tr").nth(0).expectContains("Acme Corporation")
	page.loc("#targets tbody tr").nth(1).expectContains("every 24 h")
	page.loc("#targets tbody tr").nth(1).loc("td:last-child a").expectAttr("href", "/viz/t#focus=d2")
	page.loc(".run").expectContains("active, expanding its scope")
	page.loc(".run").expectContains("Found so far: 312 new host names.")
	// what stands out is not worked out while an enumeration runs, and
	// nothing is said of the enumerations before the first two
	page.loc("#glance").expectContains("The rest is read when no enumeration runs.")
	page.loc("#glance .cchart").expectCount(0)
	page.loc("#standing").expectCount(0)
	page.loc("#newest").expectContains("www.acme.example")
	page.loc(".types").expectContains("Host names")
	p.loc(".rail .n.waits").expectText("2")
	p.loc("#access").expectContains("Operator link, 6 h 59 min left")

	// a proposal is decided from the Dashboard: its question first
	page.loc(".ask").expectCount(2)
	page.loc(".ask").first().expectContains("Merge Acme Example into Example Vendor?")
	page.loc(".ask").first().expectContains("The evidence is fair (60 of 100).")
	page.loc(".ask").first().role("button", "Approve…").click()
	// what it does is said first; the record is there for who opens it
	p.loc("#ask .asked").expectText("Merge Acme Example into Example Vendor?")
	p.loc("#ask").expectContains("You can take it back later.")
	p.loc("#ask .record pre").expectHidden()
	p.loc("#ask .record summary").click()
	p.loc("#ask .record pre").expectContains("Approve proposal dup-1? This changes the Asset Database.")
	if n := len(w.called("decide")); n != 0 {
		t.Fatalf("%d decisions were posted before Confirm", n)
	}
	p.loc("#reviewer").fill("Pat Example")
	p.loc("#askYes").click()
	page.loc(".ask").expectCount(1)
	p.loc(".rail .n.waits").expectText("1")

	// the name the user gave is recorded with it, and there the next time
	if got := w.called("decide")[0].Body.(map[string]any); got["reviewer"] != "Pat Example" {
		t.Errorf("decided with %v", got)
	}
	page.loc(".ask").first().role("button", "Reject…").click()
	p.loc("#reviewer").expectVisible()
	var kept string
	if p.loc("#reviewer").prop("value", &kept); kept != "Pat Example" {
		t.Errorf("the name kept is %q", kept)
	}
	p.loc("#askNo").click()

	// the running enumeration is a click away
	page.getText("Watch it").click()
	p.loc("#run").expectVisible()
	p.noProblems()
}

func TestAppDashboardReadOnly(t *testing.T) {
	w := newWorld()
	withProposals(w)
	w.answers["dashboard"] = obj{"access": obj{"operator": false, "reason": "This link only reads.",
		"expires": "2126-01-01T00:00:00Z"}, "pending": 2, "watches": 0, "running": []any{}, "targets": []any{},
		"newest": []any{}}
	p := openApp(t, w, "dashboard")
	p.loc("#page .note").expectText("This link only reads.")
	p.loc("#page .ask").expectCount(2)
	p.loc("#page").role("button", "Approve").expectCount(0)
	p.loc("#page").role("button", "New enumeration").expectCount(0)
	for _, name := range []string{"runs", "new", "watches"} {
		p.eval(`location.hash = "#/`+name+`"`, nil)
		p.loc("#page .note").expectText("This link only reads.")
	}
	if n := len(w.called("tool")); n != 0 {
		t.Errorf("a read-only page called %d tools", n)
	}
	p.noProblems()
}

func TestAppWatchesARun(t *testing.T) {
	w := newWorld()
	withRuns(w)
	p := openApp(t, w, "runs")
	run := p.loc("#run")
	run.expectContains("2,502")
	run.expectContains("Gave no answer: DNSRepo")
	run.expectContains("Started in the web interface.")
	run.expectContains("312new host names")
	run.expectContains("88new addresses")
	run.expectContains("1 source has no credentials, so enumerations skip it.")
	p.loc("#latest a").expectText("www.acme.example")
	p.loc("#scope tr").expectCount(3)
	p.loc("#scope tr").nth(2).expectContains("Is 203.0.113.0/24 part of Acme Example?")
	p.loc("#scope tr").nth(2).getText("Decide").expectAttr("href", "#/review/own-2")
	p.loc("#scope tr").nth(0).expectContains("you named it")
	p.loc("#scope tr").nth(1).expectContains("added as Acme Example’s: registered to it, 96 of 100 sure")

	// what brought an entry in can be taken back
	p.loc("#scope").role("button", "Undo…").click()
	p.loc("#ask").expectContains("proposal hdom-7")
	p.loc("#askNo").click()
	p.loc("#ask").expectHidden()

	// stopping asks first, and shows what was stopped
	p.loc("#stop").click()
	p.loc("#ask").expectContains("acme.example is 63% done")
	if len(w.tools("stop_enumeration")) != 0 {
		t.Fatal("the enumeration was stopped before it was confirmed")
	}
	p.loc("#askYes").click()
	run.expectAttr("data-state", "stopped")
	p.loc("#stop").expectCount(0)
	p.loc("#latest").expectCount(0)

	p.loc(".runs nav a").nth(1).click()
	changes := p.loc("#changes")
	changes.expectContains("It found 43 new assets: 41 host names, 1 autonomous system and 1 web page. " +
		"1 asset known before was not seen again.")
	changes.expectContains("This covers everything that belongs to Example Institute.")
	changes.loc(".chg").expectCount(5)
	names := changes.loc(".chg").first()
	names.loc("summary").expectContains("host names")
	names.loc("summary").click()
	names.loc("li").expectCount(40)
	names.expectContains("The first 40 of 41 are listed.")
	names.loc("input").fill("host7.")
	p.waitFor(func() (bool, string) {
		n := names.loc("li:not([hidden])").count()
		return n == 1, fmt.Sprintf("%d names match", n)
	})
	changes.loc(".chg").nth(1).expectContains("AS64500")
	changes.expectContains("Status 200 became 301")
	changes.loc(".more summary").first().click()
	changes.loc(".more .chg summary").first().click()
	changes.loc(".ties").expectContains("www.example.org")
	changes.loc(".ties").expectContains("points to")
	p.noProblems()
}

func TestAppStartsAnEnumeration(t *testing.T) {
	w := newWorld()
	withRuns(w)
	p := openApp(t, w, "new")
	plan := p.loc("#plan")
	plan.expectContains("Name a target")
	p.loc("#target").fill("nowhere")
	plan.expectContains("nowhere is not a domain")

	p.loc("#target").fill("acme.example, 198.51.100.0/24")
	plan.expectContains("Start a PASSIVE enumeration of domain acme.example?")
	p.loc("#start").expectEnabled()
	p.loc("#opt-brute_force").expectHidden()

	// an active one needs the user's word that they may test it
	p.loc("#mode-active").click()
	plan.expectContains("Start an ACTIVE enumeration")
	plan.loc("li.warn").expectContains("connects to the target's hosts")
	p.loc("#start").expectDisabled()
	p.loc("#opt-expand").check()
	p.waitFor(func() (bool, string) {
		plans := w.tools("plan_enumeration")
		return plans[len(plans)-1]["expand"] == true, "the plan was not asked for again"
	})
	time.Sleep(300 * time.Millisecond)
	p.loc("#authorized").check()
	p.loc("#start").click()
	p.loc("#run").expectVisible()

	starts := w.tools("start_enumeration")
	last := starts[len(starts)-1]
	also, _ := last["also"].([]any)
	if last["confirm"] != "digest" || last["plan_id"] != "plan-1" || last["mode"] != "active" ||
		last["expand"] != true || len(also) != 1 || also[0] != "198.51.100.0/24" {
		t.Errorf("started with %v", last)
	}
	p.noProblems()
}

func TestAppWatches(t *testing.T) {
	w := newWorld()
	withRuns(w)
	p := openApp(t, w, "watches")
	p.loc("#watches tbody tr").expectCount(1)
	p.loc("#watches").expectContains("every 24 h")
	p.loc("#watches").role("button", "Stop…").click()
	p.loc("#ask").expectContains("example.org is no longer enumerated every 24 hours")
	p.loc("#askYes").click()
	p.loc("#ask").expectHidden()
	if got := w.tools("stop_watch"); len(got) != 1 || got[0]["watch_id"] != "w1" {
		t.Errorf("stop_watch was called with %v", got)
	}

	// repeating a new enumeration makes a watch
	p.loc("#page").role("button", "New enumeration").click()
	p.loc("#target").fill("example.net")
	p.loc("#repeat").check()
	p.loc("#plan").expectContains("example.net")
	time.Sleep(600 * time.Millisecond)
	p.loc("#start").click()
	p.loc("#watches").expectVisible()
	got := w.tools("watch_target")
	if last := got[len(got)-1]; last["confirm"] != "digest" || last["every_hours"] != float64(24) {
		t.Errorf("watch_target was called with %v", last)
	}
	p.noProblems()
}

// The menu is on the Graph page too, as icons, and leads both ways; the
// search opens the graph at what was found.
func TestAppMenuAndSearch(t *testing.T) {
	w := newWorld()
	withRuns(w)
	p := open(t, w, "")
	p.loc(".rail.slim a").expectCount(10)
	p.loc(`.rail a[data-page="graph"]`).expectAttr("aria-current", "page")
	p.loc(`.rail a[data-page="review"]`).click()
	p.loc("#page h1").expectText("Review")
	p.loc("#page .ask").expectCount(2)

	p.loc("#search").fill("198.51.100.7")
	p.loc("#results li").expectCount(1)
	p.press("Enter")
	p.ready()
	p.expectHash("focus", "ip1")
	p.noProblems()
}

// A name of one word is recorded as a person's once the user says how the
// whole of it is written.
func TestAppWritesAPersonsFullName(t *testing.T) {
	w := newWorld()
	withRuns(w)
	w.proposals = []obj{{"id": "nk-3", "kind": "name_kind", "heading": "Names to decide", "assets": []any{},
		"question": "Is PatExample a person or an organization?"}}
	w.answers["confirm"] = answerFunc(func(c *call, _ *world) any {
		if c.Query.Get("as") == "person" && c.Query.Get("name") == "" {
			return reply{400, obj{"error": "a person is written with a given and a family name"}}
		}
		return obj{"writes": true, "message": "Approve proposal nk-3 as person?"}
	})
	p := openApp(t, w, "review")
	p.loc(".ask").role("button", "A person…").click()
	p.loc("#ask").expectContains("a given and a family name")
	p.loc("#askYes").click()
	p.loc("#askError").expectContains("a given and a family name")
	if n := len(w.called("decide")); n != 0 {
		t.Fatalf("%d decisions were posted without the name", n)
	}
	p.loc("#writtenAs").fill("Pat Example")
	p.loc("#askYes").click()
	p.loc("#ask").expectHidden()
	d := w.called("decide")[0].Body.(map[string]any)["decisions"].([]any)[0].(map[string]any)
	if d["as"] != "person" || d["name"] != "Pat Example" {
		t.Errorf("decided %v", d)
	}
	p.noProblems()
}
