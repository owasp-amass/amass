// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

// base is where the explorer page is served, as a link's page is.
const base = "/viz/t"

// wait is how long an expectation waits for the page to show what it
// expects, as a person waits for it.
const wait = 5 * time.Second

var (
	browserOnce sync.Once
	browserCtx  context.Context
	browserErr  error
)

// theBrowser starts Chrome once for every test; each test opens its page in
// a browser context of its own, so nothing a page keeps reaches another.
func theBrowser(t *testing.T) context.Context {
	t.Helper()
	browserOnce.Do(func() {
		// a CI runner that has just started can take longer than the usual
		// 30 seconds to start Chrome the first time
		opts := append(chromedp.DefaultExecAllocatorOptions[:], chromedp.WindowSize(1400, 900),
			chromedp.StartTimeout(2*time.Minute))
		if runtime.GOOS == "linux" {
			// The 3D drawing needs WebGL, which a Linux machine with no GPU
			// (a CI runner) has only in software, and newer Chrome no longer
			// falls back to its software renderer by itself: it is asked
			// for by name. A Mac draws with its own GPU.
			opts = append(opts, chromedp.Flag("use-gl", "angle"), chromedp.Flag("use-angle", "swiftshader-webgl"),
				chromedp.Flag("enable-unsafe-swiftshader", true), chromedp.Flag("ignore-gpu-blocklist", true))
		}
		if path := os.Getenv("AMASS_TEST_CHROME"); path != "" {
			opts = append(opts, chromedp.ExecPath(path))
		}
		if os.Geteuid() == 0 {
			// a container's root cannot use the sandbox
			opts = append(opts, chromedp.NoSandbox)
		}
		alloc, _ := chromedp.NewExecAllocator(context.Background(), opts...)
		ctx, _ := chromedp.NewContext(alloc)
		browserErr = chromedp.Do(ctx)
		browserCtx = ctx
	})
	if browserErr != nil {
		t.Fatalf("Chrome did not start (set AMASS_TEST_CHROME to its path): %v", browserErr)
	}
	return browserCtx
}

// page is the explorer opened in a browser tab, with the world answering
// its requests.
type page struct {
	t      *testing.T
	ctx    context.Context
	w      *world
	server *httptest.Server
	// what the page reported: console errors, uncaught errors and
	// requests the policy refused
	mu       sync.Mutex
	problems []string
	// where the mouse is, and whether its left button is held
	mx, my float64
	down   bool
}

// open serves the explorer from the world and loads it, at the hash given
// ("focus=nb1"). The page is ready when the focus's details are written;
// the first visit's help, which covers the drawing, is closed.
func open(t *testing.T, w *world, hash string) *page {
	t.Helper()
	p := tab(t, w)
	p.load(hash)
	return p
}

// openApp opens the web interface at one of its pages ("runs").
func openApp(t *testing.T, w *world, name string) *page {
	t.Helper()
	p := tab(t, w)
	if err := chromedp.Do(p.ctx, chromedp.Navigate(p.server.URL+base+"/app#/"+name)); err != nil {
		t.Fatal(err)
	}
	p.loc("#page h1").expectVisible()
	return p
}

// tab is a browser tab with the world answering, and no page loaded yet.
func tab(t *testing.T, w *world) *page {
	t.Helper()
	t.Parallel()
	ctx, cancel := chromedp.NewContext(theBrowser(t), chromedp.WithNewBrowserContext())
	t.Cleanup(cancel)
	ctx, cancelTime := context.WithTimeout(ctx, 2*time.Minute)
	t.Cleanup(cancelTime)

	p := &page{t: t, ctx: ctx, w: w}
	p.server = httptest.NewServer(http.HandlerFunc(p.serve))
	t.Cleanup(p.server.Close)

	if err := chromedp.Do(ctx, chromedp.EmulateViewport(1400, 900)); err != nil {
		t.Fatal(err)
	}
	go func() {
		for m, err := range chromedp.Console(ctx) {
			if err != nil {
				return
			}
			// a status the harness answers with is the page's to show, not
			// a problem
			if m.Source == "network" {
				continue
			}
			if m.Type == chromedp.ConsoleError || m.IsException() {
				p.mu.Lock()
				p.problems = append(p.problems, string(m.Type)+": "+m.Text)
				p.mu.Unlock()
			}
		}
	}()
	return p
}

// load opens the page afresh at the hash.
func (p *page) load(hash string) {
	p.t.Helper()
	u := p.server.URL + base + "/"
	if hash != "" {
		u += "#" + hash
	}
	if err := chromedp.Do(p.ctx, chromedp.Navigate("about:blank"), chromedp.Navigate(u)); err != nil {
		p.t.Fatal(err)
	}
	p.ready()
}

// ready waits for the focus's details, and closes the first visit's help.
func (p *page) ready() {
	p.t.Helper()
	p.waitFor(func() (bool, string) {
		return p.loc("#details h2").count() > 0, "the focus's details were never written"
	})
	if got := p.role("button", "Got it"); got.visible() {
		got.click()
	}
}

// reload loads the page again, keeping what the browser keeps.
func (p *page) reload() {
	p.t.Helper()
	if err := chromedp.Do(p.ctx, chromedp.Reload()); err != nil {
		p.t.Fatal(err)
	}
	p.waitFor(func() (bool, string) {
		return p.loc("#details h2").count() > 0, "the focus's details were never written"
	})
}

// serve answers the page: the page itself under the server's policy, its
// files, and its API requests from the world.
func (p *page) serve(rw http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case path == base || path == base+"/":
		rw.Header().Set("Content-Security-Policy", ExplorerPolicy())
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = WriteExplorer(rw, base)
	case path == base+"/app":
		rw.Header().Set("Content-Security-Policy", ExplorerPolicy())
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = WriteApp(rw, base)
	case strings.HasPrefix(path, base+"/static/"):
		data, ctype, ok := ExplorerFile(strings.TrimPrefix(path, base+"/static/"))
		if !ok {
			http.NotFound(rw, r)
			return
		}
		rw.Header().Set("Content-Type", ctype)
		_, _ = rw.Write(data)
	case path == base+"/api/screenshot":
		// a page's screenshot is an image, not JSON
		p.w.mu.Lock()
		p.w.calls = append(p.w.calls, &call{Request: "screenshot", Method: r.Method, Query: r.URL.Query()})
		data, ok := p.w.screenshots[r.URL.Query().Get("id")]
		p.w.mu.Unlock()
		if !ok || len(data) == 0 {
			http.NotFound(rw, r)
			return
		}
		rw.Header().Set("Content-Type", "image/png")
		_, _ = rw.Write(data)
	case strings.HasPrefix(path, base+"/api/"):
		c := &call{Request: strings.TrimPrefix(path, base+"/api/"), Method: r.Method,
			ContentType: r.Header.Get("Content-Type"), Query: r.URL.Query()}
		if r.Method == http.MethodPost {
			raw, _ := io.ReadAll(r.Body)
			if json.Unmarshal(raw, &c.Body) != nil {
				c.Body = string(raw)
			}
		}
		p.w.mu.Lock()
		p.w.calls = append(p.w.calls, c)
		status, body := p.w.answer(c)
		data, _ := json.Marshal(body)
		p.w.mu.Unlock()
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(status)
		_, _ = rw.Write(data)
	default:
		http.NotFound(rw, r)
	}
}

// noProblems fails the test when the page reported a problem.
func (p *page) noProblems() {
	p.t.Helper()
	time.Sleep(50 * time.Millisecond)
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.problems) > 0 {
		p.t.Errorf("the page reported problems:\n%s", strings.Join(p.problems, "\n"))
	}
}

// waitFor polls check until it holds, and fails the test with what it last
// said when it does not hold in time.
func (p *page) waitFor(check func() (bool, string)) {
	p.t.Helper()
	p.waitForWithin(wait, check)
}

func (p *page) waitForWithin(d time.Duration, check func() (bool, string)) {
	p.t.Helper()
	deadline := time.Now().Add(d)
	for {
		ok, why := check()
		if ok {
			return
		}
		if time.Now().After(deadline) {
			p.t.Fatal(why)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// eval runs a script in the page and decodes what it returns into out,
// which may be nil. A promise is awaited.
//
// A script that reaches the page while it is going to another address (a
// click on a link came just before) is answered with an error and not with
// what it asked: it is run again in the page that comes, within the time a
// wait has.
func (p *page) eval(script string, out any) {
	p.t.Helper()
	var v json.RawMessage
	var err error
	for deadline := time.Now().Add(wait); ; time.Sleep(50 * time.Millisecond) {
		v, err = chromedp.Run(p.ctx, chromedp.Evaluate[json.RawMessage](script, chromedp.EvalAwaitPromise))
		if err == nil || !leavingPage(err) || time.Now().After(deadline) {
			break
		}
	}
	if err != nil {
		p.t.Fatalf("%v\nin the script: %s", err, script)
	}
	if out != nil && len(v) > 0 {
		if err := json.Unmarshal(v, out); err != nil {
			p.t.Fatalf("%v: %s", err, v)
		}
	}
}

// leavingPage reports whether Chrome refused a script because the document
// it was sent to was on its way out.
func leavingPage(err error) bool {
	for _, said := range []string{"Inspected target navigated or closed", "Execution context was destroyed",
		"Cannot find context with specified id"} {
		if strings.Contains(err.Error(), said) {
			return true
		}
	}
	return false
}

// pageScript is what the tests run in the page: one object of functions
// (browser_test_page.js).
//
//go:embed browser_test_page.js
var pageScript string

// call calls a function of pageScript with the arguments, as JSON, and
// decodes what it returns into out, which may be nil.
func (p *page) call(fn string, out any, args ...any) {
	p.t.Helper()
	enc := make([]string, len(args))
	for i, a := range args {
		b, err := json.Marshal(a)
		if err != nil {
			p.t.Fatal(err)
		}
		enc[i] = string(b)
	}
	p.eval("("+pageScript+")["+jsString(fn)+"]("+strings.Join(enc, ", ")+")", out)
}

// callString calls a function of pageScript that gives text, or null.
func (p *page) callString(fn string, args ...any) string {
	p.t.Helper()
	var s *string
	p.call(fn, &s, args...)
	if s == nil {
		return ""
	}
	return *s
}

// hash returns a parameter of the page's address after #.
func (p *page) hash(key string) string {
	p.t.Helper()
	loc, err := chromedp.Run(p.ctx, chromedp.Location())
	if err != nil {
		p.t.Fatal(err)
	}
	u, err := url.Parse(loc)
	if err != nil {
		p.t.Fatal(err)
	}
	q, _ := url.ParseQuery(u.Fragment)
	return q.Get(key)
}

// expectHash waits for a parameter of the address to be want.
func (p *page) expectHash(key, want string) {
	p.t.Helper()
	p.waitFor(func() (bool, string) {
		got := p.hash(key)
		return got == want, fmt.Sprintf("the address has %s=%q, want %q", key, got, want)
	})
}

// storage reads the page's localStorage.
func (p *page) storage(key string) string {
	return p.callString("storage", key)
}

// ---- the mouse and the keyboard ----

func (p *page) do(actions ...chromedp.Action[chromedp.Void]) {
	p.t.Helper()
	if err := chromedp.Do(p.ctx, actions...); err != nil {
		p.t.Fatal(err)
	}
}

// mouseMove moves the mouse to x, y in steps, as Playwright's mouse does.
func (p *page) mouseMove(x, y float64, steps int) {
	p.t.Helper()
	steps = max(1, steps)
	fx, fy := p.mx, p.my
	for i := 1; i <= steps; i++ {
		px := fx + (x-fx)*float64(i)/float64(steps)
		py := fy + (y-fy)*float64(i)/float64(steps)
		p.do(chromedp.MouseEvent(chromedp.MouseMoved, px, py, p.buttons()))
	}
	p.mx, p.my = x, y
}

// buttons says which buttons are held while the mouse moves, so a drag is
// a drag.
func (p *page) buttons() chromedp.MouseOption {
	return func(ep *input.DispatchMouseEventParams) {
		if p.down {
			ep.Button = input.MouseButtonLeft
			ep.Buttons = 1
		}
	}
}

// mouseDown presses the left button where the mouse is.
func (p *page) mouseDown() {
	p.t.Helper()
	p.do(chromedp.MouseEvent(chromedp.MousePressed, p.mx, p.my, chromedp.ButtonLeft, chromedp.ClickCount(1)))
	p.down = true
}

// mouseUp lets the left button go where the mouse is.
func (p *page) mouseUp() {
	p.t.Helper()
	p.down = false
	p.do(chromedp.MouseEvent(chromedp.MouseReleased, p.mx, p.my, chromedp.ButtonLeft, chromedp.ClickCount(1)))
}

// clickAt clicks at x, y, count times in a row (2 is a double click).
func (p *page) clickAt(x, y float64, count int, mods ...chromedp.Modifier) {
	p.t.Helper()
	p.mouseMove(x, y, 1)
	for i := 1; i <= count; i++ {
		p.do(chromedp.MouseClickXY(x, y, chromedp.ClickCount(i), chromedp.ButtonModifiers(mods...)))
	}
}

// keyNames are the names Playwright gives keys, as kb writes them.
var keyNames = map[string]string{
	"Escape": kb.Escape, "Enter": kb.Enter, "Tab": kb.Tab, "Backspace": kb.Backspace,
	"ArrowDown": kb.ArrowDown, "ArrowUp": kb.ArrowUp, "ArrowLeft": kb.ArrowLeft, "ArrowRight": kb.ArrowRight,
	"Home": kb.Home, "End": kb.End, "PageDown": kb.PageDown, "PageUp": kb.PageUp, "Delete": kb.Delete,
	"Space": " ",
}

// press presses a key, as Playwright names it, with any modifiers before
// it: "r", "Escape", "Alt+g", "Shift+ArrowDown".
func (p *page) press(key string) {
	p.t.Helper()
	parts := strings.Split(key, "+")
	if strings.HasSuffix(key, "++") {
		parts = append(strings.Split(strings.TrimSuffix(key, "++"), "+"), "+")
	}
	var mods []chromedp.Modifier
	for _, m := range parts[:len(parts)-1] {
		switch m {
		case "Alt":
			mods = append(mods, chromedp.ModifierAlt)
		case "Shift":
			mods = append(mods, chromedp.ModifierShift)
		case "Control":
			mods = append(mods, chromedp.ModifierCtrl)
		case "Meta":
			mods = append(mods, chromedp.ModifierMeta)
		default:
			p.t.Fatalf("unknown modifier %q in %q", m, key)
		}
	}
	k := parts[len(parts)-1]
	if strings.HasPrefix(k, "Key") && len(k) == 4 {
		k = strings.ToLower(k[3:])
	}
	if named, ok := keyNames[k]; ok {
		k = named
	}
	p.do(chromedp.KeyEvent(k, chromedp.KeyModifiers(mods...)))
}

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

// ---- the harness's helpers ----

// menu opens a menu of the menu bar by its name (File, View, Chart, Go,
// Window, Help), unless it is open already.
func (p *page) menu(name string) {
	p.t.Helper()
	top := p.loc("#menubar .mtop").hasText(name).first()
	if top.attr("aria-expanded") != "true" {
		top.click()
	}
	p.waitFor(func() (bool, string) {
		return top.attr("aria-expanded") == "true", "the " + name + " menu did not open"
	})
}

// openSection opens a section of the panel by its heading, whether it
// starts open or closed.
func (p *page) openSection(name string) {
	p.t.Helper()
	sect := p.loc("#panel details.sect").hasText(name).first()
	var open bool
	sect.prop("open", &open)
	if !open {
		sect.loc("summary").first().click()
	}
}

// overlay opens an overlay's window by its name from View > Overlays, and
// waits for it to show. A window already open is left open.
func (p *page) overlay(name string) {
	p.t.Helper()
	p.menu("View")
	p.loc("#overlaysItem").click()
	choice := p.loc(".mdrop.sub [data-win]").hasText(name).first()
	choice.expectVisible()
	win := p.loc("#" + choice.attr("data-win") + "Win")
	if choice.attr("aria-checked") == "true" {
		p.press("Escape")
	} else {
		choice.click()
	}
	win.expectVisible()
}

// chartFromMenu draws a chart by its name from the Chart menu.
func (p *page) chartFromMenu(name string) {
	p.t.Helper()
	p.menu("Chart")
	p.loc("#chartItems").roleExact("menuitem", name).first().click()
}

// details is the details pane.
func (p *page) details() *locator { return p.loc("#details") }

func jsString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// near reports whether two numbers differ by less than d.
func near(a, b, d float64) bool { return math.Abs(a-b) < d }
