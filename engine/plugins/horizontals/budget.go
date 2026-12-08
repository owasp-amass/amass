// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"context"
	"log/slog"

	"github.com/owasp-amass/amass/v5/config"
	et "github.com/owasp-amass/amass/v5/engine/types"
)

// runBudget is what one session's expansion did by itself: the assets it
// admitted with no person's approval, and the candidates it asked the main
// model about. options.expansion bounds both (config.ExpansionLimits); a
// limit it does not set imposes none.
type runBudget struct {
	admitted, asked int
	// told keeps the log from repeating that a limit was reached
	told map[string]bool
}

// budget returns the session's budget, made on first use and dropped when
// the session ends.
func (h *horizPlugin) budget(sess et.Session) *runBudget {
	key := sess.ID().String()
	h.mu.Lock()
	defer h.mu.Unlock()
	if b, ok := h.budgets[key]; ok {
		return b
	}
	b := &runBudget{told: map[string]bool{}}
	h.budgets[key] = b
	context.AfterFunc(sess.Ctx(), func() {
		h.mu.Lock()
		delete(h.budgets, key)
		h.mu.Unlock()
	})
	return b
}

// mayAdmit reports whether the session's expansion may admit one more asset
// by itself; past options.expansion.admissions, candidates wait for a person.
func (h *horizPlugin) mayAdmit(sess et.Session) bool {
	limit, _ := sess.Config().ExpansionLimits()
	b := h.budget(sess)
	h.mu.Lock()
	defer h.mu.Unlock()
	if limit == config.Unlimited || b.admitted < limit {
		return true
	}
	h.limitReached(sess, b, "admissions", limit)
	return false
}

// mayAsk reports whether the session may ask the main model about one more
// candidate; past options.expansion.model_decisions, candidates wait for a
// person.
func (h *horizPlugin) mayAsk(sess et.Session) bool {
	_, limit := sess.Config().ExpansionLimits()
	b := h.budget(sess)
	h.mu.Lock()
	defer h.mu.Unlock()
	if limit == config.Unlimited || b.asked < limit {
		return true
	}
	h.limitReached(sess, b, "model_decisions", limit)
	return false
}

// admittedOne counts an asset the expansion admitted by itself.
func (h *horizPlugin) admittedOne(sess et.Session) {
	b := h.budget(sess)
	h.mu.Lock()
	b.admitted++
	h.mu.Unlock()
}

// askedOne counts a candidate the main model was asked about.
func (h *horizPlugin) askedOne(sess et.Session) {
	b := h.budget(sess)
	h.mu.Lock()
	b.asked++
	h.mu.Unlock()
}

// limitReached logs, once per session and limit, that the limit was reached.
// It is called with h.mu held.
func (h *horizPlugin) limitReached(sess et.Session, b *runBudget, which string, limit int) {
	if b.told[which] {
		return
	}
	b.told[which] = true
	sess.Log().Info("scope expansion reached its limit: further candidates wait for a person",
		"limit", "options.expansion."+which, "value", limit, slog.Group("plugin", "name", h.name))
}
