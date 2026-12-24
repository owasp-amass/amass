// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// exportFiles are the files the page makes, as the server lists them.
func exportFiles(t *testing.T) []any {
	t.Helper()
	var c struct{ Files []any }
	if err := json.Unmarshal(semantics.File("export_files.json"), &c); err != nil || len(c.Files) == 0 {
		t.Fatal("export_files.json: ", err)
	}
	return c.Files
}

// withExports gives the world the files the Exports page makes, two
// deliveries, one of them not set up, and three data sources.
func withExports(t *testing.T, w *world) {
	t.Helper()
	withRuns(w)
	w.answers["exports"] = obj{"files": exportFiles(t),
		"deliveries": []any{"findings to splunk", "alerts to slack"}}
	w.answers["export_file"] = answerFunc(func(c *call, _ *world) any {
		if c.Query.Get("name") == "zap" {
			return reply{400, obj{"error": "the engagement is over"}}
		}
		return obj{"subject": c.Query.Get("subject"), "id": "d1", "file": "targets.txt", "type": "text/plain",
			"content": "www.acme.example\n", "notes": []any{"1 name", "Left out: 2 addresses"}}
	})
	w.answers["deliver"] = answerFunc(func(c *call, _ *world) any {
		body := c.Body.(map[string]any)
		if body["confirm"] != "digest" {
			return obj{"subject": body["subject"], "id": "d1", "question": "Send what is stored for acme.example to your tools?",
				"confirm": "digest", "failed": true, "log": "Would send 12 records to splunk\nFailed: slack has no webhook"}
		}
		return obj{"subject": body["subject"], "id": "d1", "done": true, "log": "Sent 12 findings to splunk"}
	})
	from := []any{"environment", "client-a"}
	w.answers["sources"] = answerFunc(func(_ *call, w *world) any {
		w.mu.Lock()
		defer w.mu.Unlock()
		return obj{"can_add": true, "sources": []any{
			obj{"name": "Censys", "finds": "Hosts that serve the same page", "needs": []any{"Username or account ID", "Secret"}, "from": []any{}},
			obj{"name": "IPinfo", "finds": "The country an IP address is in", "free": true, "needs": []any{"API key"}, "from": []any{}},
			obj{"name": "Shodan", "finds": "Hosts that serve the same page", "needs": []any{"API key"}, "from": from}}}
	})
	w.answers["key_remove"] = answerFunc(func(c *call, w *world) any {
		if c.Body.(map[string]any)["confirm"] != "digest" {
			return obj{"question": "Remove the Shodan credentials from the set client-a?", "confirm": "digest"}
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		from = from[:1]
		return obj{"done": true}
	})
	tools := w.answers["tool"].(answerFunc)
	w.answers["tool"] = answerFunc(func(c *call, w *world) any {
		switch c.Body.(map[string]any)["tool"] {
		case "export_check":
			return obj{"result": obj{"systems": []any{
				obj{"name": "splunk", "use": "SIEM", "state": "ready", "detail": "set up"},
				obj{"name": "slack", "use": "alerts", "state": "problem", "detail": "slack has no webhook"}},
				"others_not_set_up": []any{"jira"}}}
		case "add_data_source_key":
			return obj{"result": obj{"url": "http://127.0.0.1:1/datasource-key/one",
				"expires": time.Now().Add(15 * time.Minute).Format(time.RFC3339)}}
		}
		return tools(c, w)
	})
}

func TestAppExports(t *testing.T) {
	w := newWorld()
	withExports(t, w)
	p := openApp(t, w, "exports")
	p.loc(".xfile").expectCount(len(exportFiles(t)))
	p.loc("#files").expectContains("No engagement scope is set")
	// what was saved is kept for the test, since the browser saves no file
	p.eval(`URL.createObjectURL = (b) => { b.text().then((t) => { window.savedText = t; }); return "#"; };
		HTMLAnchorElement.prototype.click = function () { window.savedAs = this["download"]; }`, nil)

	targets := p.loc(`[data-file="targets"]`)
	targets.loc("select").first().selectOption("addresses")
	targets.role("button", "Download").click()
	targets.expectContains("Saved as acme.example-targets.txt.")
	targets.expectContains("Left out: 2 addresses")
	p.waitFor(func() (bool, string) {
		var name, text string
		p.eval(`window.savedAs || ""`, &name)
		p.eval(`window.savedText || ""`, &text)
		return name == "acme.example-targets.txt" && text == "www.acme.example\n", "saved " + name + ": " + text
	})
	if q := w.called("export_file")[0].Query; q.Get("include") != "addresses" || q.Get("subject") != "acme.example" ||
		q.Get("since") != "30d" {
		t.Errorf("asked for %v", q)
	}
	p.loc(`[data-file="zap"]`).role("button", "Download").click()
	p.loc(`[data-file="zap"] .error`).expectText("the engagement is over")

	// what would be sent is shown before it is
	p.loc("#deliver").click()
	p.loc("#ask").expectContains("Would send 12 records to splunk")
	p.loc("#ask").expectContains("Some of it cannot be sent as it is.")
	p.loc("#askYes").click()
	p.loc("#send").expectContains("Sent 12 findings to splunk")
	calls := w.called("deliver")
	if len(calls) != 2 || calls[1].Body.(map[string]any)["confirm"] != "digest" {
		t.Errorf("%d deliveries were posted", len(calls))
	}

	p.loc("#check").click()
	p.loc("#systems li").expectCount(2)
	p.loc("#systems li").nth(1).expectContains("Not right yet")
	p.loc("#systems").expectContains("Not set up: jira.")
	p.noProblems()
}

func TestAppDataSources(t *testing.T) {
	w := newWorld()
	withExports(t, w)
	p := openApp(t, w, "sources")
	p.loc("#page .lead").expectContains("1 of the 3 data sources that need credentials have them.")
	rows := p.loc("#sources tbody tr")
	rows.expectCount(3)
	rows.first().expectContains("Shodan")
	rows.first().expectContains("the environment")

	p.loc(`[data-source="Censys"]`).role("button", "Add…").click()
	p.loc("#ask").expectContains("It asks for: Username or account ID, Secret.")
	p.loc("#keySet").fill("client-b")
	p.loc("#askYes").click()
	p.loc(`[data-source="Censys"] a`).expectAttr("href", "http://127.0.0.1:1/datasource-key/one")
	if got := w.tools("add_data_source_key"); len(got) != 1 || got[0]["source"] != "Censys" || got[0]["set"] != "client-b" {
		t.Errorf("a page was asked for with %v", got)
	}

	p.loc(`[data-source="Shodan"]`).role("button", "Remove the Shodan credentials from the set client-a").click()
	p.loc("#ask").expectContains("Remove the Shodan credentials from the set client-a?")
	if n := len(w.called("key_remove")); n != 1 {
		t.Fatalf("%d removals were posted", n)
	}
	p.loc("#askYes").click()
	p.loc("#ask").expectHidden()
	rows.first().expectNotContains("client-a")
	p.noProblems()
}

func TestAppExportsReadOnly(t *testing.T) {
	w := newWorld()
	w.answers["dashboard"] = obj{"access": obj{"operator": false, "reason": "This link only reads.",
		"expires": "2126-01-01T00:00:00Z"}, "pending": 0, "watches": 0, "running": []any{}, "targets": []any{},
		"newest": []any{}}
	w.answers["exports"] = obj{"files": exportFiles(t), "deliveries": []any{}, "scope": "/etc/amass/scope.yaml"}
	p := openApp(t, w, "exports")
	p.loc("#send").expectContains("This link only reads.")
	p.loc("#deliver").expectCount(0)
	p.loc("#files").expectContains("scope allows: /etc/amass/scope.yaml.")
	p.loc(`[data-file="report"]`).role("button", "Download").click()
	p.loc("#subject").expectFocused()
	p.eval(`location.hash = "#/sources"`, nil)
	p.loc("#page .note").expectText("This link only reads.")
	if n := len(w.called("sources")) + len(w.called("export_file")); n != 0 {
		t.Errorf("a read-only page made %d calls it may not", n)
	}
	p.noProblems()
}
