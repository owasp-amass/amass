// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v6/internal/confighelp"
)

const appConfig = `# Our settings for acme.example
scope:
  ports: [80, 443]   # the web only
options:
  database: "postgres://acme:***@db.example:5432/assetdb"
  # go gently
  probe_pace_ms: 900
  background_hold: 20m
  bruteforce:
    enabled: true
`

// withConfigs gives the world a folder of configurations, read and changed
// by the code the server uses, and returns the folder's files.
func withConfigs(t *testing.T, w *world) confighelp.Files {
	t.Helper()
	withRuns(w)
	dir := t.TempDir()
	for name, content := range map[string]string{"config.yaml": appConfig, "quiet.yaml": "options:\n  probe_pace_ms: 5000\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files := confighelp.Files{Current: filepath.Join(dir, "config.yaml")}
	form, err := confighelp.LoadForm()
	if err != nil {
		t.Fatal(err)
	}
	read := func(name string) any {
		content, version, err := files.Read(name)
		if err != nil {
			return reply{422, obj{"error": err.Error()}}
		}
		d := files.Draft(name, content)
		d.Name, d.Version = name, version
		return d
	}
	w.answers["config_form"] = obj{"groups": form.Groups, "asset_types": []any{"FQDN", "IPAddress", "Organization"},
		"examples": []any{obj{"name": "quiet", "title": "A quiet run", "about": "Few requests, far apart."}}}
	w.answers["config_files"] = answerFunc(func(*call, *world) any {
		list, _ := files.List()
		return obj{"files": list, "can_save": true}
	})
	w.answers["config"] = answerFunc(func(c *call, _ *world) any {
		if c.Query.Get("example") != "" {
			return files.Draft("", "# A quiet run\noptions:\n  probe_pace_ms: 9000\n")
		}
		name := c.Query.Get("name")
		if name == "" {
			name = files.InUse()
		}
		return read(name)
	})
	type posted struct {
		Name, Content, Version, Confirm string
		Edits                           []confighelp.Edit
	}
	body := func(c *call) (p posted) {
		raw, _ := json.Marshal(c.Body)
		_ = json.Unmarshal(raw, &p)
		return p
	}
	w.answers["config_edit"] = answerFunc(func(c *call, _ *world) any {
		p := body(c)
		content, err := confighelp.ApplyEdits(p.Content, p.Edits)
		if err != nil {
			return reply{422, obj{"error": err.Error()}}
		}
		return files.Draft(p.Name, content)
	})
	w.answers["config_save"] = answerFunc(func(c *call, _ *world) any {
		p := body(c)
		if p.Confirm != "digest" {
			was, _, _ := files.Read(p.Name)
			return obj{"question": "Save the changes to " + p.Name + "?", "confirm": "digest",
				"changes": confighelp.Excerpt(confighelp.Diff(was, p.Content))}
		}
		if err := files.Save(p.Name, p.Content, p.Version); err != nil {
			return reply{422, obj{"error": err.Error()}}
		}
		return obj{"saved": read(p.Name)}
	})
	return files
}

func setting(p *page, path string) *locator { return p.loc(`.set[data-path="` + path + `"]`) }

// A password that changes reads the same on both sides of the difference
// once passwords are hidden, so the save dialog is given a line of its own
// for it. The line is drawn as a note, apart from the lines around it.
func TestAppSaysAPasswordChange(t *testing.T) {
	w := newWorld()
	withConfigs(t, w)
	w.answers["config_save"] = answerFunc(func(*call, *world) any {
		return obj{"question": "Save the changes to config.yaml?", "confirm": "digest",
			"changes": "  options:\n+   probe_pace_ms: 1500\n" +
				"! the password in options.database changes (passwords are not shown)"}
	})
	p := openApp(t, w, "settings/pace")
	p.loc(".cfgstatus").expectContains("Amass accepts this file.")

	pace := setting(p, "options.probe_pace_ms")
	pace.loc(".side input").fill("1500")
	p.press("Tab")
	pace.expectClass("changed")
	p.loc("#cfgSave").click()

	p.loc("#ask .diff .note").expectCount(1)
	p.loc("#ask .diff .note").expectContains("the password in options.database changes")
	p.loc("#ask .diff .add").expectCount(1)
	p.loc("#ask .diff .del").expectCount(0)
	p.noProblems()
}

func TestAppChangesSettings(t *testing.T) {
	w := newWorld()
	files := withConfigs(t, w)
	p := openApp(t, w, "settings/pace")
	p.loc("#cfgPick option").expectCount(2)
	p.loc(".cfgstatus").expectContains("Amass accepts this file.")
	p.loc(`.cfgnav a[aria-current="true"]`).expectAttr("data-group", "pace")
	p.loc("#cfgSave").expectDisabled()
	p.loc(".cfgfile").expectContains("# go gently")

	// a number: written where it is, marked in both places, and given back
	pace := setting(p, "options.probe_pace_ms")
	pace.loc(".side input").fill("1500")
	p.press("Tab")
	p.loc(".cfgfile .ours").expectText("probe_pace_ms: 1500")
	pace.expectClass("changed")
	p.loc(".cfgstatus").expectContains("1 setting changed and not saved.")
	pace.loc(".reset").click()
	p.loc(".cfgfile").expectNotContains("probe_pace_ms")
	p.loc(".cfgfile").expectContains("# Our settings")
	p.loc("#undoAll").click()
	p.loc(".cfgfile").expectContains("probe_pace_ms: 900")
	p.loc(".cfgstatus").expectNotContains("not saved")

	// a line of the file leads to its setting
	p.loc(`.cfgfile [data-n="3"]`).click()
	ports := setting(p, "scope.ports")
	ports.expectVisible()
	ports.loc(".items li").expectCount(2)
	ports.loc(".below input").fill("8443, 443")
	p.press("Enter")
	ports.loc(".items li").expectCount(3)
	p.loc(".cfgfile .ours").expectContains("ports: [80, 443, 8443] # the web only")

	// what is found leads to its group
	p.loc("#cfgFind").fill("ports")
	setting(p, "scope.ports").expectVisible()
	p.loc("#cfgFind").fill("")

	// saving asks with the changes, and keeps the comments
	p.loc("#showChanges").click()
	p.loc("#changesTable tbody tr").expectCount(1)
	p.loc("#askYes").click()
	p.loc("#ask").expectHidden()
	p.loc("#cfgSave").click()
	p.loc("#ask .diff").expectContains("8443")
	p.loc("#ask").expectContains("kept beside it as config.yaml.previous")
	if got, _, _ := files.Read("config.yaml"); got != appConfig {
		t.Fatal("the file was saved before it was confirmed")
	}
	p.loc("#askYes").click()
	p.loc("#ask").expectHidden()
	p.loc(".cfgstatus").expectNotContains("not saved")
	got, _, _ := files.Read("config.yaml")
	if !strings.Contains(got, "8443") || !strings.Contains(got, "# the web only") || !strings.Contains(got, "# go gently") {
		t.Errorf("saved:\n%s", got)
	}
	p.noProblems()
}

// Every group is drawn, and each kind of control writes what Amass reads.
func TestAppSettingsControls(t *testing.T) {
	w := newWorld()
	withConfigs(t, w)
	form, err := confighelp.LoadForm()
	if err != nil {
		t.Fatal(err)
	}
	p := openApp(t, w, "settings")
	for _, g := range form.Groups {
		p.loc(`.cfgnav a[data-group="` + g.ID + `"]`).click()
		p.loc(".cfgset h2").first().expectText(g.Title)
		p.loc(".cfgset > .set").expectCount(len(g.Fields))
	}

	// a switch, a group of parts, a rule
	p.loc(`.cfgnav a[data-group="collect"]`).click()
	sw := p.loc(".cfgset .set .side button.switch").first()
	was := sw.attr("aria-checked")
	sw.click()
	p.loc(".cfgfile .ours").expectCount(1)
	if now := sw.attr("aria-checked"); now == was {
		t.Error("the switch did not turn")
	}
	p.loc("#undoAll").click()

	p.loc(`.cfgnav a[data-group="rules"]`).click()
	add := p.loc(".addrule")
	add.loc("select").selectOption("FQDN")
	add.loc("input").fill("IPAddress")
	add.role("button", "Add a rule").click()
	rule := p.loc(".rule").nth(1)
	rule.expectContains("FQDN to IPAddress")
	rule.loc(".rr").expectCount(6)
	rule.expectContains("Believed from")
	p.loc(".cfgfile .ours").expectCount(3)
	p.loc(".cfgfile").expectContains("FQDN->IPAddress:")
	p.loc(".cfgfile").expectContains("confidence: 50")
	p.loc(".cfgstatus").expectContains("Amass accepts this file.")
	rule.loc("h3 .x").click()
	p.loc(".rule").expectCount(1)
	p.loc(".cfgfile").expectNotContains("FQDN->IPAddress")
	p.noProblems()
}

func TestAppConfigurationFiles(t *testing.T) {
	w := newWorld()
	files := withConfigs(t, w)
	p := openApp(t, w, "settings")

	// text typed by hand is checked before it is used
	p.loc("#editText").click()
	p.loc("#cfgText").fill("scope:\n  ports: [web]\n")
	p.loc("#editText").click()
	p.loc(".cfgstatus .bad").expectContains("would not accept this file")
	p.loc("#cfgSave").expectDisabled()

	// a new file, from an example; what was changed is given up first
	p.loc("#cfgNew").click()
	p.loc("#ask").expectContains("not saved")
	p.loc("#askYes").click()
	p.loc("#cfgName").fill("quiet")
	p.loc("#askYes").click()
	p.loc("#askError").expectContains("There is a file quiet.yaml already.")
	p.loc("#cfgName").fill("client-a")
	p.loc("#cfgFrom").selectOption("A quiet run")
	p.loc("#ask").expectContains("Few requests, far apart.")
	p.loc("#askYes").click()
	p.loc("#ask").expectHidden()
	p.loc(".cfgstatus").expectContains("Not saved yet.")
	p.loc("#cfgSave").click()
	p.loc("#askYes").click()
	p.loc("#ask").expectHidden()
	p.loc("#cfgPick option").expectCount(3)
	if got, _, err := files.Read("client-a.yaml"); err != nil || !strings.Contains(got, "9000") {
		t.Errorf("saved %q, %v", got, err)
	}

	// an enumeration can use it
	p.eval(`location.hash = "#/new"`, nil)
	p.loc("#target").fill("acme.example")
	p.loc("#configFile option").expectCount(3)
	p.loc("#configFile").selectOption("client-a.yaml")
	p.waitFor(func() (bool, string) {
		plans := w.tools("plan_enumeration")
		return len(plans) > 0 && plans[len(plans)-1]["config_file"] == "client-a.yaml", "the file was not planned with"
	})
	p.noProblems()
}
