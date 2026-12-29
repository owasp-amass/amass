// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/net/pacer"
)

// A data source that is paused or slowed puts a request off (internal/net/
// pacer) rather than let it give up while it waits. Most plugins drop a
// request's error, so the handler call is told through its session's
// context instead, and the handler is called again with the event once the
// source can be asked: up to putOffRetries times, the wait counting as the
// session's background work, as a parked handler's does.

// putOffRetries is how many times a handler call a source put off is made
// again for its event.
const putOffRetries = 3

// putOffCheck is how often a waiting call looks whether the run's other work
// is done, since the run waits for a data source that refuses requests no
// longer than for its other background work (options.background_hold).
var putOffCheck = 30 * time.Second

// minPutOffWait and maxPutOffWait bound the wait before a call put off is
// made again.
var (
	minPutOffWait = 30 * time.Second
	maxPutOffWait = time.Hour
)

// putOffs gathers what the requests of one handler call were put off by.
type putOffs struct {
	mu    sync.Mutex
	until time.Time
	hosts []string
	done  bool
}

// note records a request put off, until the call has returned: work the
// handler left running after it is not the call's.
func (p *putOffs) note(off *pacer.PutOff) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.done || off == nil {
		return
	}
	if off.Until.After(p.until) {
		p.until = off.Until
	}
	if !slices.Contains(p.hosts, off.Host) {
		p.hosts = append(p.hosts, off.Host)
	}
}

// close ends the call and reports whether any of its requests were put off,
// and until when.
func (p *putOffs) close() (time.Time, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.done = true
	return p.until, len(p.hosts) > 0
}

// eventMu guards the events of the calls in flight: each call is given a
// copy of its event, handlers that share a position are called with the
// same event at once, and what a call recorded on its copy is written back.
var eventMu sync.Mutex

// noticeSession is the session a handler is called with: its context tells
// the call of the requests a data source put off.
type noticeSession struct {
	et.Session
	ctx context.Context
}

func (s noticeSession) Ctx() context.Context { return s.ctx }

// callHandler calls the handler with the event, its session's context
// telling the call of the requests put off, and reports whether a request
// was put off, until when, and the handler's error.
func callHandler(h *et.Handler, e *et.Event) (time.Time, bool, error) {
	if e == nil || e.Session == nil {
		return time.Time{}, false, runHandler(h, e)
	}

	offs := &putOffs{}
	eventMu.Lock()
	ev := *e
	eventMu.Unlock()
	had := ev.Meta != nil
	ev.Session = noticeSession{Session: e.Session, ctx: pacer.WithNotice(e.Session.Ctx(), offs.note)}
	err := runHandler(h, &ev)
	until, put := offs.close()
	// what the call recorded on the event, such as the DNS record types a
	// name has (which the probes need), is there for the handlers after it.
	// A Meta the event had is shared with the copy, so only a new one is
	// written back, unless a handler at the same position wrote one first.
	if !had && ev.Meta != nil {
		eventMu.Lock()
		if e.Meta == nil {
			e.Meta = ev.Meta
		}
		eventMu.Unlock()
	}
	return until, put, err
}

// retryPutOff calls the handler with the event again once until has come,
// counted as the session's background work, unless the session ends first or
// has had nothing else to do for its background hold; tries is how many
// retries were made already.
func retryPutOff(h *et.Handler, e *et.Event, until time.Time, tries int) {
	sess := e.Session
	tally := et.EventTallyFrom(sess.Ctx())
	name := pluginName(h)
	switch {
	case sess.Done():
		tally.Note(name, et.EventEnded)
		return
	case tries >= putOffRetries:
		tally.Note(name, et.EventGaveUp)
		return
	}

	wait := min(max(time.Until(until), minPutOffWait), maxPutOffWait)
	stats := sess.Stats()
	stats.AddBackground(1)
	stats.AddOptional(1)
	// unguarded: the handler is called through runHandler, which turns its
	// panic into the event's error; what is left here is the pipeline's own
	go func() {
		defer stats.AddBackground(-1)
		come := waitPutOff(sess, wait)
		// the call itself is work the run waits for
		stats.AddOptional(-1)
		if come != et.EventRetried {
			tally.Note(name, come)
			return
		}

		tally.Note(name, et.EventRetried)
		again, put, err := callHandler(h, e)
		var pending *et.PendingError
		switch {
		case put:
			retryPutOff(h, e, again, tries+1)
		case errors.As(err, &pending):
			park(h, e, pending.DecisionID)
		case err != nil:
			sess.Log().Error("handler failed when called again after a data source put it off", "handler", h.Name,
				"error", err)
		}
	}()
}

// waitPutOff waits before a call put off is made again. It returns
// EventRetried when the call is due, EventEnded when the session ended, and
// EventGaveUp when the run's other work was done for its background hold.
func waitPutOff(sess et.Session, wait time.Duration) int {
	due := time.NewTimer(wait)
	defer due.Stop()
	check := time.NewTicker(putOffCheck)
	defer check.Stop()
	for {
		select {
		case <-sess.Ctx().Done():
			return et.EventEnded
		case <-due.C:
			if sess.Done() {
				return et.EventEnded
			}
			return et.EventRetried
		case <-check.C:
			if sess.Stats().Held(sess.Config().BackgroundHoldDuration()) {
				return et.EventGaveUp
			}
		}
	}
}
