// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
)

// The scored expansion of an organization reads what is stored about it, and
// most of that is stored after the organization itself comes by: the
// organization's handler runs before the collectors that ask about it, the
// certificate search and the official-website lookup answer minutes later,
// and certificates and registrations arrive for as long as the session
// runs. One run per organization, made when it first came by, saw none of
// it. So an organization is scored again as its session goes on: whenever
// something that names it comes by or a collector says it stored something
// about it (evidenceStored), no closer together than defaultEvalGap, and
// after each of defaultReevals for what is stored without either: the names
// DNS gives, fingerprints, mail records.
const defaultEvalGap = 2 * time.Minute

// defaultReevals are the waits before the scheduled runs, each counted from
// the end of the run before it. The last wait repeats for as long as the
// session runs.
var defaultReevals = []time.Duration{5 * time.Minute, 15 * time.Minute, 45 * time.Minute}

// The two scored passes, paced separately for the same organization.
const (
	passDomains        = "domains"
	passInfrastructure = "infrastructure"
)

// evaluation is the scored expansion of one organization in one session,
// for one pass: when it ran, when it runs next, and what it last said, so
// that a later run logs only what changed. The plugin's mutex guards it.
type evaluation struct {
	running bool
	// last is when the last run ended
	last time.Time
	// next is when a run is scheduled, zero when none is
	next time.Time
	// step is how many scheduled runs were set up
	step int
	// summary is the last run's counts, and said what the last run
	// concluded about each candidate
	summary string
	said    map[string]string
}

// counts are one run's candidates: those with strong evidence, those left
// to a review, and of the strong ones those added to scope and those in
// scope already.
type counts struct {
	strong, review, added, inScope int
}

// evaluate runs a pass for the organization now, or, when the pass is
// running or ran within the gap, once more when the gap has passed. After
// a run it sets up the next scheduled one: the waits of reevals in turn,
// then the last of them again and again.
func (h *horizPlugin) evaluate(sess et.Session, orgEnt *dbt.Entity, pass string, run func(*evaluation)) {
	if sess.Done() {
		return
	}
	key := sess.ID().String() + "|" + pass + "|" + orgEnt.ID
	again := func() { h.evaluate(sess, orgEnt, pass, run) }

	h.mu.Lock()
	ev := h.evals[key]
	if ev == nil {
		ev = &evaluation{said: make(map[string]string)}
		h.evals[key] = ev
		// forgotten with its session
		context.AfterFunc(sess.Ctx(), func() {
			h.mu.Lock()
			delete(h.evals, key)
			h.mu.Unlock()
		})
	}
	if wait := h.evalGap - time.Since(ev.last); ev.running || wait > 0 {
		if ev.running {
			wait = h.evalGap
		}
		h.runLater(sess, ev, wait, again)
		h.mu.Unlock()
		return
	}
	ev.running = true
	h.mu.Unlock()

	run(ev)

	h.mu.Lock()
	ev.running, ev.last = false, time.Now()
	if len(h.reevals) > 0 && ev.next.IsZero() {
		h.runLater(sess, ev, h.reevals[min(ev.step, len(h.reevals)-1)], again)
		ev.step++
	}
	h.mu.Unlock()
}

// runLater schedules a run after the wait, unless one is scheduled sooner;
// a later one already scheduled gives way. The caller holds the plugin's
// mutex.
func (h *horizPlugin) runLater(sess et.Session, ev *evaluation, wait time.Duration, run func()) {
	at := time.Now().Add(wait)
	if !ev.next.IsZero() && !ev.next.After(at) {
		return
	}

	ev.next = at
	time.AfterFunc(wait, func() {
		h.mu.Lock()
		due := ev.next.Equal(at)
		if due {
			ev.next = time.Time{}
		}
		h.mu.Unlock()

		if due && !sess.Done() {
			run()
		}
	})
}

// say logs what a run concluded about a candidate, with the reason when
// there is one. A later run that concludes the same says nothing.
func (h *horizPlugin) say(sess et.Session, ev *evaluation, candidate, msg, reason string, args ...any) {
	h.mu.Lock()
	same := ev.said[candidate] == msg+"|"+reason
	ev.said[candidate] = msg + "|" + reason
	h.mu.Unlock()
	if same {
		return
	}

	if reason != "" {
		args = append(args, "reason", reason)
	}
	sess.Log().Info(msg, append(args, slog.Group("plugin", "name", h.name))...)
}

// summarize logs a run's counts under msg, when they differ from those of
// the run before it.
func (h *horizPlugin) summarize(sess et.Session, ev *evaluation, msg, org string, c counts) {
	summary := fmt.Sprint(c)

	h.mu.Lock()
	same := ev.summary == summary
	ev.summary = summary
	h.mu.Unlock()
	if same {
		return
	}

	sess.Log().Info(msg, "org", org, "candidates", c.strong+c.review, "strong", c.strong,
		"added", c.added, "in_scope", c.inScope, "for_review", c.review, slog.Group("plugin", "name", h.name))
}
