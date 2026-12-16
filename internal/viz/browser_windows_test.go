// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestOverlaysOpenAsWindows(t *testing.T) {
	w := newWorld()
	w.answers["attack_paths"] = answerFunc(func(_ *call, w *world) any { return attackPlan(w) })
	p := open(t, w, "")

	// the overlays are windows now, not sections of the left pane
	p.loc("#panel #sigOwnership").expectCount(0)
	p.loc("#panel #ovAttack").expectCount(0)
	p.loc("#signalsWin #sigOwnership").expectCount(1)
	p.loc("#attackWin #ovAttack").expectCount(1)

	// View > Overlays lists them, each with its key, and opens one
	p.menu("View")
	p.loc("#overlaysItem").click()
	sub := p.loc(".mdrop.sub")
	sub.expectVisible()
	sub.loc("[data-win]").expectTexts("Signals g", "Attack paths p", "Review r", "Reconcile i")
	sub.loc(`[data-win="signals"]`).click()
	sub.expectHidden()
	p.loc("#signalsWin").expectVisible()
	// opening the signals window draws nothing until one is chosen in it
	p.loc("#sigOwnership").expectChecked(false)
	p.expectHash("ov", "")

	// the Window menu lists them too, ticked when open
	p.menu("Window")
	p.loc("#winSignals").expectAttr("aria-checked", "true")
	p.loc("#winAttack").expectAttr("aria-checked", "false")
	p.press("Escape")

	// a key opens one: the attack paths window draws the paths, and is on top
	p.press("p")
	p.loc("#attackWin").expectVisible()
	p.loc("#ovAttack").expectChecked(true)
	p.loc("#attackPaths li").expectCount(2)
	p.loc("#attackWin").expectClass("front")
	p.expectHash("ov", "attack")
	// the one last pressed on comes to the top
	p.loc("#signalsTitle").click()
	p.loc("#signalsWin").expectClass("front")

	// closing a window leaves what it drew
	p.loc("#attackClose").click()
	p.loc("#attackWin").expectHidden()
	p.loc("#ovAttack").expectChecked(true)
	p.menu("View")
	p.loc("#overlaysItem").click()
	p.loc(`.mdrop.sub [data-win="attack"]`).expectAttr("aria-checked", "false")
	p.loc(`.mdrop.sub [data-win="signals"]`).expectAttr("aria-checked", "true")
	p.press("Escape")
	p.press("g")
	p.loc("#signalsWin").expectHidden()
	p.noProblems()
}

func TestOverlaysSubmenuByKeyboard(t *testing.T) {
	w := newWorld()
	p := open(t, w, "")
	p.press("Alt+KeyV")
	drop(p, "View").expectVisible()
	// at Overlays (the lists before it keep their own arrow keys), right
	// goes into it and left back out
	p.eval(`document.getElementById('overlaysItem').focus()`, nil)
	p.loc("#overlaysItem").expectFocused()
	p.press("ArrowRight")
	p.loc(".mdrop.sub").expectVisible()
	p.loc(`.mdrop.sub [data-win="signals"]`).expectFocused()
	// up and down stay in the submenu
	p.press("ArrowUp")
	p.loc(`.mdrop.sub [data-win="reconcile"]`).expectFocused()
	p.press("ArrowLeft")
	p.loc(".mdrop.sub").expectHidden()
	p.loc("#overlaysItem").expectFocused()
	drop(p, "View").expectVisible()
	p.press("ArrowRight")
	p.press("Enter")
	p.loc("#signalsWin").expectVisible()
	drop(p, "View").expectHidden()
	p.noProblems()
}

// openFile hands the page a file in the file input css finds, as choosing
// it in the browser's dialog does.
func (p *page) openFile(css, name, content string) {
	p.t.Helper()
	sel, _ := json.Marshal(css)
	n, _ := json.Marshal(name)
	c, _ := json.Marshal(content)
	p.eval(`(() => {
  const input = document.querySelector(`+string(sel)+`);
  const dt = new DataTransfer();
  dt.items.add(new File([`+string(c)+`], `+string(n)+`, { type: 'text/plain' }));
  input.files = dt.files;
  input.dispatchEvent(new Event('change', { bubbles: true }));
})()`, nil)
}

// differences is a file amass reconcile -o wrote, as JSON Lines: one name
// the inventory lacks, one address a cloud account does not hold, one name
// both list with different addresses, and one the inventory lists that
// Amass has never seen.
const differences = `{"schema":"amass.difference/1","time":"2026-12-15T10:00:00Z","subject":"acme.example","subject_type":"domain","difference":"unknown_to_inventory","kind":"name","asset":"www.acme.example","asset_type":"FQDN","asset_id":"d2"}
{"schema":"amass.difference/1","time":"2026-12-15T10:00:00Z","subject":"acme.example","subject_type":"domain","difference":"unknown_to_inventory","reason":"dangling_address","kind":"address","asset":"198.51.100.7","asset_type":"IPAddress","asset_id":"ip1"}
{"schema":"amass.difference/1","time":"2026-12-15T10:00:00Z","subject":"acme.example","subject_type":"domain","difference":"disagreement","reason":"addresses_differ","kind":"name","asset":"acme.example","asset_id":"d1","row":4,"inventory":"203.0.113.9","amass":"198.51.100.7"}
{"schema":"amass.difference/1","time":"2026-12-15T10:00:00Z","subject":"acme.example","subject_type":"domain","difference":"not_seen","reason":"never","kind":"name","asset":"old.acme.example","row":7}
not a record
`

func TestReconcileOpensADifferencesFile(t *testing.T) {
	w := newWorld()
	p := open(t, w, "focus=d1")
	p.menu("File")
	p.loc("#openDiffs").expectVisible()
	p.press("Escape")
	p.openFile("#diffFile", "acme-differences.jsonl", differences)
	p.loc("#reconcileWin").expectVisible()
	p.loc("#diffNote").expectText("acme-differences.jsonl: 4 differences for acme.example; 1 line not read.")
	heads := p.loc("#diffList li.head")
	heads.expectCount(3)
	heads.first().expectContains("Amass holds, the inventory does not list")
	heads.first().expectContains("2")
	heads.nth(1).expectContains("Both hold, and they disagree")
	heads.nth(2).expectContains("The inventory lists, Amass has not seen")
	items := p.loc("#diffList li.diff")
	items.expectCount(4)
	items.nth(1).expectContains("names point at it, and the cloud account does not hold it")
	items.nth(2).expectContains("its addresses differ · inventory: 203.0.113.9, Amass: 198.51.100.7 · row 4")
	// what Amass does not hold cannot be drawn
	items.nth(3).loc("button").expectCount(0)
	items.nth(3).expectContains("old.acme.example")
	items.nth(3).expectContains("never seen by Amass · row 7")

	// a difference drawn and shown
	items.nth(1).loc("button").first().click()
	p.details().expectContains("198.51.100.7")
	p.loc(`#graph`).expectVisible()
	// a heading lights all of its differences
	heads.first().loc("button").first().click()
	p.details().expectContains("From the differences · 2 assets")
	p.loc("#spotBar").expectVisible()
	p.loc("#spotLabel").expectText("Amass holds, the inventory does not list")

	// the file is read in the page: nothing about it reached the server
	for _, c := range w.allCalls() {
		raw := c.Request + " " + c.Query.Encode() + " " + strings.TrimSpace(toJSON(c.Body))
		if strings.Contains(raw, "old.acme.example") || strings.Contains(raw, "difference") {
			t.Errorf("the page sent the file's content: %s", raw)
		}
	}
	// and nothing of it is kept
	if s := p.storageAll(); strings.Contains(s, "old.acme.example") {
		t.Errorf("the page kept the file: %s", s)
	}
	p.noProblems()
}

// nodeHas reports whether a drawn asset has a class.
func nodeHas(p *page, id, class string) bool {
	var ok bool
	p.eval(`document.getElementById('graph')._cyreg.cy.getElementById(`+jsString(id)+`).hasClass(`+
		jsString(class)+`)`, &ok)
	return ok
}

func jsString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// expectRing waits for a drawn asset to have the ring of kind, and no
// other, or none when kind is empty.
func expectRing(p *page, id, kind string) {
	p.t.Helper()
	p.waitFor(func() (bool, string) {
		var on []string
		for _, k := range []string{"dangling", "disagree", "unknown"} {
			if nodeHas(p, id, "diff"+k) {
				on = append(on, k)
			}
		}
		got := strings.Join(on, ",")
		return got == kind, id + " has the rings " + got + ", want " + kind
	})
}

// The drawn assets a differences file names are ringed by kind, those it
// brings in are ringed as they come, and the rings can be turned off.
func TestReconcileRingsTheDrawing(t *testing.T) {
	w := newWorld()
	p := open(t, w, "focus=d1")
	p.loc(`#graph`).expectVisible()
	expectRing(p, "d2", "")
	p.openFile("#diffFile", "acme-differences.jsonl", differences)
	expectRing(p, "d1", "disagree")
	expectRing(p, "d2", "unknown")
	p.loc("#diffDrawn").expectText("2 assets of 3 in the drawing are ringed; click a difference to draw its asset.")
	heads := p.loc("#diffList li.head")
	heads.first().loc(".ring").expectCount(2)
	heads.nth(1).loc(".ring").expectCount(1)
	heads.nth(2).loc(".ring").expectCount(0)

	// the address a cloud account does not hold is brought in, ringed
	p.loc("#diffList li.diff").nth(1).loc("button").first().click()
	p.details().expectContains("198.51.100.7")
	expectRing(p, "ip1", "dangling")
	p.loc("#diffDrawn").expectText("3 assets of 3 in the drawing are ringed; click a difference to draw its asset.")

	p.loc("#diffRing").uncheck()
	expectRing(p, "d1", "")
	expectRing(p, "ip1", "")
	p.loc("#diffDrawn").expectText("Rings are off.")
	p.loc("#diffRing").check()
	expectRing(p, "d2", "unknown")
	p.noProblems()
}

func TestReconcileReadsCSV(t *testing.T) {
	w := newWorld()
	p := open(t, w, "focus=d1")
	p.press("i")
	p.loc("#reconcileWin").expectVisible()
	p.loc("#diffNote").expectText("No file is open.")
	// written with -columns: no schema, and an inventory's text holding a comma
	csv := "difference,reason,kind,asset,asset_id,inventory,amass\r\n" +
		"disagreement,owner_differs,name,www.acme.example,d2,\"Acme, Inc.\",Acme Example\r\n"
	p.openFile("#diffFile", "diffs.csv", csv)
	p.loc("#diffNote").expectText("diffs.csv: 1 difference.")
	p.loc("#diffList li.diff").first().expectContains("its owner differs · inventory: Acme, Inc., Amass: Acme Example")
	p.noProblems()
}

func TestReconcileRefusesAnotherExport(t *testing.T) {
	w := newWorld()
	p := open(t, w, "focus=d1")
	findings := `{"schema":"amass.finding/1","subject":"acme.example","lens":"exposure","kind":"admin_panel"}` + "\n"
	p.openFile("#diffFile", "findings.jsonl", findings)
	p.loc("#diffNote").expectText(
		"findings.jsonl holds no differences: its records are amass.finding/1. Open a file amass reconcile -o wrote.")
	p.loc("#diffList li").expectCount(0)
	p.openFile("#diffFile", "broken.csv", "a,b\n1,2\n")
	p.loc("#diffNote").expectText(
		"broken.csv could not be read: its first row does not name the difference and asset columns.")
	p.noProblems()
}

// storageAll is all the page keeps in the browser's storage, as one text.
func (p *page) storageAll() string {
	var s string
	p.eval(`JSON.stringify(Object.assign({}, localStorage, sessionStorage))`, &s)
	return s
}

// toJSON writes a request's body as JSON, for a search of what it sent.
func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
