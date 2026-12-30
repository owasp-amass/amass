// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import (
	"strings"

	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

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
