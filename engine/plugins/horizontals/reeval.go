// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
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

// defaultReevals are the waits before the scheduled runs, the first counted
// from the pass's first run and each later one from the scheduled run
// before it. The last wait repeats for as long as the session runs. The
// scheduled runs keep their own time: a run an event asks for neither
// replaces one nor uses one up.
var defaultReevals = []time.Duration{5 * time.Minute, 15 * time.Minute, 45 * time.Minute}

// defaultDrainCheck is how often the plugin looks whether a session has
// nothing left but background work, to score its organizations a last time
// (watchDrain).
const defaultDrainCheck = 5 * time.Second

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
	// next is when a run the gap put off is scheduled, zero when none is
	next time.Time
	// timed reports that the scheduled runs are set up, and step how many
	// of them were
	timed bool
	step  int
	// run is the pass itself, for the session's last pass
	run func(*evaluation)
	// summary is the last run's counts, and said what the last run
	// concluded about each candidate
	summary string
	said    map[string]string
}

// counts are one run's candidates: all of them, those whose evidence is
// enough to add them, those left to a review, those added to scope and
// those in scope already. A candidate in scope already is not left to a
// review, whatever its evidence says now.
type counts struct {
	candidates, strong, review, added, inScope int
}

// countsOf are the counts of a run before it decides anything: the
// candidates its evidence would add, and the others.
func countsOf(expand, needsReview int) counts {
	return counts{candidates: expand + needsReview, strong: expand, review: needsReview}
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
		ev = &evaluation{said: make(map[string]string), run: run}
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
	if len(h.reevals) > 0 && !ev.timed {
		ev.timed = true
		h.runTimed(sess, ev, again)
	}
	h.mu.Unlock()
	h.watchDrain(sess)
}

// runTimed sets up the next scheduled run: the waits of reevals in turn,
// then the last of them again and again, until the session ends. When one
// is due the next is set up first, whatever becomes of the run, which the
// gap may put off. The scheduled runs were set up after any run that found
// none pending, and a run that an event asked for inside the gap replaced
// the pending one: a few events early in a session used up the short waits,
// and the next scheduled run was 45 minutes away. The caller holds the
// plugin's mutex.
func (h *horizPlugin) runTimed(sess et.Session, ev *evaluation, run func()) {
	wait := h.reevals[min(ev.step, len(h.reevals)-1)]
	ev.step++
	time.AfterFunc(wait, func() {
		if sess.Done() {
			return
		}
		h.mu.Lock()
		h.runTimed(sess, ev, run)
		h.mu.Unlock()
		run()
	})
}

// watchDrain starts, once for a session, the watcher that scores the
// session's organizations a last time when nothing but background work is
// left: what the last minutes of a session stored was scored only by the
// next session. The watcher counts as background work, so the session is
// not finished before the last pass. When the pass queued more work, by
// admitting something, the watcher waits for that work and scores again;
// it ends when a pass queued nothing.
func (h *horizPlugin) watchDrain(sess et.Session) {
	id := sess.ID().String()
	h.mu.Lock()
	every := h.drainCheck
	if every <= 0 || h.watching[id] {
		h.mu.Unlock()
		return
	}
	h.watching[id] = true
	h.mu.Unlock()

	stats := sess.Stats()
	stats.AddBackground(1)
	go func() {
		defer support.Guard(sess, "horizontals: watching the run drain")
		defer stats.AddBackground(-1)
		defer func() {
			h.mu.Lock()
			delete(h.watching, id)
			h.mu.Unlock()
		}()

		settled, scored := 0, -1
		tick := time.NewTicker(every)
		defer tick.Stop()
		for {
			select {
			case <-sess.Ctx().Done():
				return
			case <-tick.C:
			}
			if sess.Done() {
				return
			}
			if !support.SessionDrained(stats) {
				settled = 0
				continue
			}
			if settled++; settled < 2 {
				continue
			}

			stats.RLock()
			total := stats.WorkItemsTotal
			stats.RUnlock()
			if total == scored {
				// the last pass queued nothing: the session can end
				return
			}
			scored, settled = total, 0
			h.lastPass(sess)
		}
	}()
}

// lastPass runs each of the session's passes once more, whatever the gap.
func (h *horizPlugin) lastPass(sess et.Session) {
	prefix := sess.ID().String() + "|"
	h.mu.Lock()
	var evs []*evaluation
	for key, ev := range h.evals {
		if strings.HasPrefix(key, prefix) && ev.run != nil {
			evs = append(evs, ev)
		}
	}
	h.mu.Unlock()

	var ran int
	for _, ev := range evs {
		h.mu.Lock()
		if ev.running {
			h.mu.Unlock()
			continue
		}
		ev.running = true
		h.mu.Unlock()

		ev.run(ev)
		ran++

		h.mu.Lock()
		ev.running, ev.last = false, time.Now()
		h.mu.Unlock()
	}
	if ran > 0 {
		sess.Log().Info("horizontal correlation scored a last time", "passes", ran,
			slog.Group("plugin", "name", h.name))
	}
}

// runLater schedules a run the gap put off, after the wait, unless one is
// scheduled sooner; a later one already scheduled gives way. The caller
// holds the plugin's mutex.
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

	sess.Log().Info(msg, "org", org, "candidates", c.candidates, "strong", c.strong,
		"added", c.added, "in_scope", c.inScope, "for_review", c.review, slog.Group("plugin", "name", h.name))
}
