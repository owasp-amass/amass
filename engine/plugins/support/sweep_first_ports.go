// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oamnet "github.com/owasp-amass/open-asset-model/network"
)

// The first-port checks of options.sweep_probes: likely were made as each
// swept address was handled. A dead address takes a check two seconds, so
// a session went through several new addresses a second, most of which
// nothing answers at, in the same minutes as its probes of the hosts that
// are there, and some of those probes' connections were lost: runs found
// fewer services than runs that probe every port of every swept address,
// which stay long on each address and reach a new one less than once a
// second. So the checks are paced. A handler that asks about a swept
// address with no DNS name is told to hold back at once, and the address
// waits its turn here: one address each options.sweep_first_pace_ms, in
// the order they were asked about. An address that shows a host is no
// longer held back and gets a second look, at which every port is probed.
// The session counts the checks as background work, so it is not reported
// finished before they are made.

// firstPortsPaceKey is what the pacer of a session's first-port checks
// spaces: all of them, as one.
const firstPortsPaceKey = "swept addresses"

// sweepCheck is the first-port check of one swept address: the event of
// the handler that asked, the address, the ports to try and the handler
// the connections are counted under.
type sweepCheck struct {
	e      *et.Event
	ip     *oamnet.IPAddress
	ports  []int
	source string
}

// firstPortChecks are a session's paced first-port checks: those waiting
// their turn, in order; the entity IDs of the addresses whose check waits
// or is under way; the pacer that spaces them; and whether the worker that
// starts them runs (runFirstPorts). They are kept for as long as the
// session lives, with nothing waiting too: the pacer remembers when the
// last check started, and an address that arrives a moment after the line
// emptied must still wait its interval.
type firstPortChecks struct {
	sess    et.Session
	queue   []*sweepCheck
	pending map[string]bool
	pacer   *et.ProbePacer
	running bool
}

// queueFirstPorts puts a swept address in line for its first-port check,
// once, and starts the session's worker when it is not running. An address
// that comes when maxSweepVerdicts wait is not checked and stays held back.
// The checks of sessions that are done are dropped when a session's are
// first made.
func queueFirstPorts(e *et.Event, ip *oamnet.IPAddress, ports []int, source string, pace time.Duration) {
	sess := e.Session

	sweepProbes.Lock()
	c, ok := sweepProbes.checks[sess.ID()]
	if !ok {
		for id, old := range sweepProbes.checks {
			if old.sess.Done() {
				delete(sweepProbes.checks, id)
			}
		}
		c = &firstPortChecks{sess: sess, pending: map[string]bool{}, pacer: et.NewProbePacer(pace, 0)}
		sweepProbes.checks[sess.ID()] = c
	}
	if c.pending[e.Entity.ID] || len(c.pending) >= maxSweepVerdicts {
		sweepProbes.Unlock()
		return
	}
	c.pending[e.Entity.ID] = true
	c.queue = append(c.queue, &sweepCheck{e: e, ip: ip, ports: ports, source: source})
	start := !c.running
	c.running = true
	sweepProbes.Unlock()

	if start {
		// counted before the worker starts, so the session is not
		// reported finished between an address's work and its check
		sess.Stats().AddBackground(1)
		go func() {
			defer Guard(sess, "sweep: first-port checks")
			runFirstPorts(sess)
		}()
	}
}

// runFirstPorts starts the session's waiting first-port checks, one each
// pace interval, each on its own so that a slow one does not hold the
// others back. It ends when none waits or the session ends, and counts,
// as each check under way does, as the session's background work.
func runFirstPorts(sess et.Session) {
	stats := sess.Stats()
	defer stats.AddBackground(-1)

	for {
		sweepProbes.Lock()
		c := sweepProbes.checks[sess.ID()]
		if c == nil || len(c.queue) == 0 || sess.Done() {
			if c != nil {
				c.running = false
				if sess.Done() {
					delete(sweepProbes.checks, sess.ID())
				}
			}
			sweepProbes.Unlock()
			return
		}
		next := c.queue[0]
		c.queue[0] = nil
		c.queue = c.queue[1:]
		pacer := c.pacer
		sweepProbes.Unlock()

		if err := pacer.Pace(sess.Ctx(), firstPortsPaceKey); err != nil {
			// the session ended while this one waited its turn
			sweepProbes.Lock()
			delete(sweepProbes.checks, sess.ID())
			sweepProbes.Unlock()
			return
		}
		stats.AddBackground(1)
		go func() {
			defer Guard(sess, "sweep: one first-port check")
			defer stats.AddBackground(-1)
			next.run(sess)
		}()
	}
}

// run makes the first-port check of one swept address that is still held
// back. An address that shows a host, or has a DNS name by now, is no
// longer held back, and is put back in the session's backlog for its
// second look unless a forward name stored meanwhile has done that
// (LookAgainAtSwept).
func (c *sweepCheck) run(sess et.Session) {
	addr := c.e.Entity
	defer firstPortsDone(sess, addr.ID)

	k := writtenKey{session: sess.ID(), key: addr.ID}
	sweepProbes.Lock()
	v := sweepProbes.verdicts[k]
	sweepProbes.Unlock()
	if v == nil || sess.Done() {
		return
	}

	v.mu.Lock()
	held := v.held
	v.mu.Unlock()
	if !held {
		// a handler found it named at a second look, and probed it
		return
	}

	ctx, cancel := context.WithTimeout(sess.Ctx(), 30*time.Second)
	named := addressNamed(ctx, sess.DB(), addr)
	cancel()
	if !named && !showsLife(c.e, c.ip, c.ports, c.source) {
		return
	}

	v.mu.Lock()
	v.held = false
	v.mu.Unlock()
	if firstLook(k) {
		lookWhenFinished(sess, addr)
	}
}

// firstPortsDone records that the first-port check of the address with the
// entity ID was made.
func firstPortsDone(sess et.Session, id string) {
	sweepProbes.Lock()
	defer sweepProbes.Unlock()

	if c := sweepProbes.checks[sess.ID()]; c != nil {
		delete(c.pending, id)
	}
}

// firstPortsWaiting reports whether the session has first-port checks
// waiting their turn or under way.
func firstPortsWaiting(sess et.Session) bool {
	sweepProbes.Lock()
	defer sweepProbes.Unlock()

	c := sweepProbes.checks[sess.ID()]
	return c != nil && len(c.pending) > 0
}

// sweepWork is a session's work as the sweep budget asks about it
// (SweepWork): its backlog, in which the work of an address whose
// first-port check waits its turn or is under way is not finished. Judged
// before its check, such an address would be found dead and removed before
// anything had looked at it, and one that then showed a host would have
// earned its netblock no refund.
type sweepWork struct{ sess et.Session }

// sweepWorkOf returns the session's work for the sweep budget.
func sweepWorkOf(sess et.Session) SweepWork { return sweepWork{sess: sess} }

func (w sweepWork) Has(e *dbt.Entity) bool { return w.sess.Backlog().Has(e) }

func (w sweepWork) Finished(ids ...string) map[string]bool {
	done := w.sess.Backlog().Finished(ids...)

	sweepProbes.Lock()
	defer sweepProbes.Unlock()
	if c := sweepProbes.checks[w.sess.ID()]; c != nil {
		for id := range done {
			if c.pending[id] {
				delete(done, id)
			}
		}
	}
	return done
}
