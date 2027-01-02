// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"fmt"
	"testing"
	"time"

	"github.com/chromedp/chromedp"

	"github.com/owasp-amass/amass/v6/internal/lens"
)

// sideList is where the list beside a page is: how far it is scrolled, its
// top on the screen, and how far the page is scrolled.
type sideList struct{ List, Top, Page float64 }

func (p *page) sideList(css string) sideList {
	p.t.Helper()
	var s sideList
	p.eval(`(() => { const e = document.querySelector(`+jsString(css)+`);
		return { List: e.scrollTop, Top: e.getBoundingClientRect().top, Page: document.getElementById('page').scrollTop }; })()`, &s)
	return s
}

func (p *page) scrollTo(css string, by float64) {
	p.t.Helper()
	var at float64
	p.eval(fmt.Sprintf(`(document.querySelector(%s).scrollTop = %f)`, jsString(css), by), &at)
}

// pressHere clicks a link where it is, without scrolling to it first.
func (p *page) pressHere(css string) {
	p.t.Helper()
	p.eval(`(() => { const e = document.querySelector(`+jsString(css)+`); e.focus({ preventScroll: true }); e.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true })); return true; })()`,
		new(bool))
}

// low makes the window a short one, where the lists scroll.
func (p *page) low() {
	p.t.Helper()
	if err := chromedp.Do(p.ctx, chromedp.EmulateViewport(1400, 480)); err != nil {
		p.t.Fatal(err)
	}
}

// Choosing a report leaves the list of them where it was, on a short window
// where it scrolls, and shows the report from its start.
func TestReportsListKeepsItsPlace(t *testing.T) {
	w := newWorld()
	withReports(t, w)
	p := openApp(t, w, "reports")
	p.low()
	p.loc("#nothing").expectVisible()
	p.scrollTo(".reports > nav", 260)
	before := p.sideList(".reports > nav")
	if before.List < 200 {
		t.Fatalf("the list does not scroll: %+v", before)
	}
	// one in view, pressed where it is
	var names []string
	p.eval(`(() => { const list = document.querySelector('.reports > nav'), { top: from, bottom: to } = list.getBoundingClientRect();
		return [...list.querySelectorAll('a')].filter((e) => { const { top, bottom } = e.getBoundingClientRect(); return top > from + 20 && bottom < to - 20; })
			.map((e) => e.getAttribute('data-report')); })()`, &names)
	if len(names) < 2 {
		t.Fatalf("in view: %v", names)
	}
	for _, name := range names[:2] {
		p.pressHere(`a[data-report="` + name + `"]`)
		p.loc(`a[data-report="`+name+`"]`).expectAttr("aria-current", "true")
		p.loc("#page h2").expectText(reportTitle(t, name))
		p.loc("#nothing").expectVisible()
		if at := p.sideList(".reports > nav"); at != before {
			t.Errorf("after choosing %s the list is at %+v, was at %+v", name, at, before)
		}
	}
	p.loc(`a[data-report="` + names[1] + `"]`).expectFocused()
}

// A long report read some way down gives way to the start of the next one, with
// the list where it was.
func TestReportsStartAtTheTop(t *testing.T) {
	w := newWorld()
	withReports(t, w)
	p := openApp(t, w, "reports/certificates/acme.example")
	p.low()
	p.loc("#report .rtable").expectCount(2)
	p.loc(`a[data-report="certificates"]`).expectInViewport()
	p.scrollTo("#page", 200)
	before := p.sideList(".reports > nav")
	if before.Page != 200 {
		t.Fatalf("the report is not read far down: %+v", before)
	}
	var next string
	p.eval(`document.querySelector('a[data-report="certificates"]').previousElementSibling.getAttribute('data-report')`, &next)
	p.pressHere(`a[data-report="` + next + `"]`)
	p.loc("#page h2").expectText(reportTitle(t, next))
	p.loc("#nothing").expectVisible()
	p.loc("#page h2").expectInViewport()
	after := p.sideList(".reports > nav")
	if after.List != before.List || !near(after.Top, before.Top, 1) {
		t.Errorf("the list is at %+v, was at %+v", after, before)
	}
}

// The list of enumerations keeps its place too, when one is chosen and when
// one that runs is drawn again.
func TestEnumerationsListKeepsItsPlace(t *testing.T) {
	w := newWorld()
	var more []any
	for i := range 20 {
		more = append(more, obj{"run_id": fmt.Sprintf("33333333-3333-4333-8333-%012d", i),
			"target": fmt.Sprintf("host%d.example.org", i), "mode": "passive", "state": "finished",
			"started_at": "2026-12-01T10:00:00Z", "ended_at": "2026-12-01T11:00:00Z"})
	}
	withRuns(w, more...)
	p := openApp(t, w, "runs/"+theRun)
	p.low()
	p.loc(".runs .figures").expectVisible()
	p.scrollTo(".runs > nav", 300)
	before := p.sideList(".runs > nav")
	if before.List != 300 {
		t.Fatalf("the list does not scroll: %+v", before)
	}
	// it runs, and is drawn again
	drawn := len(w.tools("enumeration_status"))
	p.waitForWithin(20*time.Second, func() (bool, string) {
		return len(w.tools("enumeration_status")) > drawn+1, "the page is not drawn again"
	})
	if at := p.sideList(".runs > nav"); at != before {
		t.Errorf("drawn again, the list is at %+v, was at %+v", at, before)
	}
	p.eval(`(document.querySelector('.runs > nav').dataset.before = 'yes')`, new(string))
	p.pressHere(`.runs > nav a[href$="000000000004"]`)
	p.loc(".runs > nav[data-before]").expectCount(0)
	p.loc(`.runs > nav a[href$="000000000004"]`).expectFocused()
	if at := p.sideList(".runs > nav"); at != before {
		t.Errorf("after a choice the list is at %+v, was at %+v", at, before)
	}
}

func reportTitle(t *testing.T, name string) string {
	t.Helper()
	for _, r := range lens.ReportRules() {
		if r.Lens == name {
			return r.Title
		}
	}
	t.Fatalf("no report %q", name)
	return ""
}
