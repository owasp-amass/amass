// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"fmt"
	"slices"
	"strings"

	"github.com/chromedp/chromedp"
)

// ---- locators ----

// step is one step of finding elements, as the page's script reads it.
type step struct {
	Kind  string `json:"k"`
	Value string `json:"v,omitempty"`
	Name  string `json:"name,omitempty"`
	Re    string `json:"re,omitempty"`
	Exact bool   `json:"exact,omitempty"`
	N     int    `json:"n"`
}

// locator finds elements as Playwright's locators do: by CSS, by role and
// name, by the text they hold, and one of several.
type locator struct {
	p     *page
	steps []step
	desc  string
}

func (p *page) loc(css string) *locator {
	return &locator{p: p, steps: []step{{Kind: "css", Value: css}}, desc: css}
}

// role finds by an ARIA role and an accessible name (a substring, without
// regard to case); name may be "" for any.
func (p *page) role(role, name string) *locator {
	return (&locator{p: p, desc: "page"}).role(role, name)
}

func (l *locator) with(s step, desc string) *locator {
	return &locator{p: l.p, steps: append(append([]step{}, l.steps...), s), desc: l.desc + " " + desc}
}

func (l *locator) loc(css string) *locator { return l.with(step{Kind: "css", Value: css}, css) }

func (l *locator) role(role, name string) *locator {
	return l.with(step{Kind: "role", Value: role, Name: name}, fmt.Sprintf("role=%s[%q]", role, name))
}

// roleExact finds by a role and the whole accessible name.
func (l *locator) roleExact(role, name string) *locator {
	return l.with(step{Kind: "role", Value: role, Name: name, Exact: true}, fmt.Sprintf("role=%s[%q exact]", role, name))
}

// roleRe finds by a role and a name a regular expression matches.
func (l *locator) roleRe(role, re string) *locator {
	return l.with(step{Kind: "role", Value: role, Re: re}, fmt.Sprintf("role=%s[/%s/]", role, re))
}

// hasText keeps the elements that hold the text (without regard to case).
func (l *locator) hasText(text string) *locator {
	return l.with(step{Kind: "text", Value: text}, fmt.Sprintf("has %q", text))
}

// has keeps the elements holding an element css finds that holds the text.
func (l *locator) has(css, text string) *locator {
	return l.with(step{Kind: "has", Value: css, Name: text}, fmt.Sprintf("has %s %q", css, text))
}

// getText finds the elements whose own text is the text (a substring,
// without regard to case), the innermost.
func (l *locator) getText(text string) *locator {
	return l.with(step{Kind: "gettext", Value: text}, fmt.Sprintf("text %q", text))
}

func (l *locator) nth(n int) *locator {
	return l.with(step{Kind: "nth", N: n}, fmt.Sprintf("nth=%d", n))
}
func (l *locator) first() *locator { return l.nth(0) }

// run calls a function of the page's helpers with the locator's steps
// and the arguments, and decodes what it returns into out.
func (l *locator) run(fn string, out any, args ...any) {
	l.p.t.Helper()
	l.p.call(fn, out, append([]any{l.steps}, args...)...)
}

func (l *locator) count() int {
	var n int
	l.run("count", &n)
	return n
}

// text is the first element's text, its whitespace tidied, or "".
func (l *locator) text() string {
	var s string
	l.run("text", &s)
	return s
}

// texts are every element's text, tidied.
func (l *locator) texts() []string {
	var s []string
	l.run("texts", &s)
	return s
}

// visible reports whether the first element is drawn: in the page, not
// hidden, and with a size.
func (l *locator) visible() bool {
	var v bool
	l.run("visible", &v)
	return v
}

func (l *locator) attr(name string) string {
	var s *string
	l.run("attr", &s, name)
	if s == nil {
		return ""
	}
	return *s
}

func (l *locator) prop(name string, out any) {
	l.run("prop", out, name)
}

func (l *locator) checked() bool {
	var v bool
	l.prop("checked", &v)
	return v
}

func (l *locator) enabled() bool {
	var v bool
	l.run("enabled", &v)
	return v
}

// box is where the first element is, in the page's pixels.
type box struct{ X, Y, Width, Height float64 }

func (l *locator) box() box {
	l.p.t.Helper()
	var b *box
	l.run("box", &b)
	if b == nil {
		l.p.t.Fatalf("%s: no element to measure", l.desc)
	}
	return *b
}

// point is where the first element can be clicked: the middle of it, once
// it is scrolled into view, visible, enabled and not covered by another
// element. why says what stops it.
func (l *locator) point() (x, y float64, why string) {
	var r struct {
		X, Y float64
		Why  string
	}
	l.run("point", &r)
	return r.X, r.Y, r.Why
}

// actionable waits for the first element to be clickable, and gives where.
func (l *locator) actionable() (float64, float64) {
	l.p.t.Helper()
	var x, y float64
	l.p.waitFor(func() (bool, string) {
		var why string
		x, y, why = l.point()
		return why == "", l.desc + ": " + why
	})
	return x, y
}

// click clicks the first element with the mouse, once it can be.
func (l *locator) click(mods ...chromedp.Modifier) {
	l.p.t.Helper()
	x, y := l.actionable()
	l.p.clickAt(x, y, 1, mods...)
}

func (l *locator) dblclick() {
	l.p.t.Helper()
	x, y := l.actionable()
	l.p.clickAt(x, y, 2)
}

// hover moves the mouse over the first element, once nothing covers it.
func (l *locator) hover() {
	l.p.t.Helper()
	x, y := l.actionable()
	l.p.mouseMove(x, y, 1)
}

// check ticks a box that is not ticked; uncheck clears one that is.
func (l *locator) check() {
	l.p.t.Helper()
	if !l.checked() {
		l.click()
	}
	l.p.waitFor(func() (bool, string) { return l.checked(), l.desc + " was not ticked" })
}

func (l *locator) uncheck() {
	l.p.t.Helper()
	if l.checked() {
		l.click()
	}
	l.p.waitFor(func() (bool, string) { return !l.checked(), l.desc + " was not cleared" })
}

// fill puts text in a field, as typing it would: the field's input event
// is raised.
func (l *locator) fill(text string) {
	l.p.t.Helper()
	l.actionable()
	l.run("fill", nil, text)
}

// selectOption picks an option of a select by its value or its label.
func (l *locator) selectOption(valueOrLabel string) {
	l.p.t.Helper()
	l.actionable()
	var ok bool
	l.run("choose", &ok, valueOrLabel)
	if !ok {
		l.p.t.Fatalf("%s has no option %q", l.desc, valueOrLabel)
	}
}

// ---- expectations ----

func (l *locator) expectText(want string) {
	l.p.t.Helper()
	l.p.waitFor(func() (bool, string) {
		got := l.text()
		return got == want && l.count() > 0, fmt.Sprintf("%s has the text %q, want %q", l.desc, got, want)
	})
}

func (l *locator) expectTextRe(re string) {
	l.p.t.Helper()
	l.p.waitFor(func() (bool, string) {
		var ok bool
		l.run("textMatches", &ok, re)
		return ok, fmt.Sprintf("%s has the text %q, want /%s/", l.desc, l.text(), re)
	})
}

func (l *locator) expectContains(want string) {
	l.p.t.Helper()
	l.p.waitFor(func() (bool, string) {
		got := l.text()
		return strings.Contains(got, strings.Join(strings.Fields(want), " ")) && l.count() > 0,
			fmt.Sprintf("%s has the text %q, want it to hold %q", l.desc, got, want)
	})
}

func (l *locator) expectNotContains(want string) {
	l.p.t.Helper()
	l.p.waitFor(func() (bool, string) {
		got := l.text()
		return !strings.Contains(got, want), fmt.Sprintf("%s has the text %q, want it without %q", l.desc, got, want)
	})
}

func (l *locator) expectCount(n int) {
	l.p.t.Helper()
	l.p.waitFor(func() (bool, string) {
		got := l.count()
		return got == n, fmt.Sprintf("%s finds %d elements, want %d", l.desc, got, n)
	})
}

func (l *locator) expectVisible() {
	l.p.t.Helper()
	l.p.waitFor(func() (bool, string) { return l.visible(), l.desc + " is not visible" })
}

func (l *locator) expectHidden() {
	l.p.t.Helper()
	l.p.waitFor(func() (bool, string) { return !l.visible(), l.desc + " is visible" })
}

func (l *locator) expectEnabled() {
	l.p.t.Helper()
	l.p.waitFor(func() (bool, string) { return l.enabled(), l.desc + " is disabled" })
}

func (l *locator) expectDisabled() {
	l.p.t.Helper()
	l.p.waitFor(func() (bool, string) { return l.count() > 0 && !l.enabled(), l.desc + " is enabled" })
}

func (l *locator) expectChecked(want bool) {
	l.p.t.Helper()
	l.p.waitFor(func() (bool, string) {
		return l.count() > 0 && l.checked() == want, fmt.Sprintf("%s ticked is not %v", l.desc, want)
	})
}

func (l *locator) expectAttr(name, want string) {
	l.p.t.Helper()
	l.p.waitFor(func() (bool, string) {
		got := l.attr(name)
		return got == want, fmt.Sprintf("%s has %s=%q, want %q", l.desc, name, got, want)
	})
}

// expectFocused waits for the first element to have the focus.
func (l *locator) expectFocused() {
	l.p.t.Helper()
	l.p.waitFor(func() (bool, string) {
		var ok bool
		l.run("focused", &ok)
		return ok, l.desc + " does not have the focus"
	})
}

// expectTexts waits for the elements' texts to be want, in order.
func (l *locator) expectTexts(want ...string) {
	l.p.t.Helper()
	l.p.waitFor(func() (bool, string) {
		got := l.texts()
		return slices.Equal(got, want), fmt.Sprintf("%s has the texts %q, want %q", l.desc, got, want)
	})
}

// expectInViewport waits for the first element to be at least partly in
// the window.
func (l *locator) expectInViewport() {
	l.p.t.Helper()
	l.p.waitFor(func() (bool, string) {
		var in bool
		l.run("inViewport", &in)
		return in, l.desc + " is not in the window"
	})
}
