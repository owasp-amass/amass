// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"log/slog"
	"sync"

	"github.com/google/uuid"
	et "github.com/owasp-amass/amass/v5/engine/types"
)

// Tallies counts, for each session, what a plugin did by outcome, and logs
// the counts once when the session ends, so a run shows that the plugin ran
// and what came of it. A session the plugin recorded nothing for gets no
// line.
type Tallies struct {
	mu       sync.Mutex
	sessions map[uuid.UUID]*tally
	outcomes int
	log      func() *slog.Logger
	render   func(counts []int) (string, []any)
}

// tally counts one session's outcomes.
type tally struct {
	mu     sync.Mutex
	counts []int
}

// NewTallies returns tallies of the outcomes numbered 0 to outcomes-1. log
// gives the plugin's logger at the time a summary is written. render turns a
// session's counts into the message and attributes of its summary line; no
// message, no line.
func NewTallies(outcomes int, log func() *slog.Logger, render func(counts []int) (string, []any)) *Tallies {
	return &Tallies{sessions: make(map[uuid.UUID]*tally), outcomes: outcomes, log: log, render: render}
}

// NewCountTallies returns tallies whose summary line is msg with each count
// that is not zero, named by the key at its place in keys. log is where the
// plugin keeps its logger, which it has once it has started.
func NewCountTallies(msg string, keys []string, log **slog.Logger) *Tallies {
	return NewTallies(len(keys), func() *slog.Logger { return *log },
		func(counts []int) (string, []any) { return msg, CountAttrs(keys, counts) })
}

// Record counts one outcome for the session.
func (t *Tallies) Record(sess et.Session, outcome int) {
	t.Add(sess, outcome, 1)
}

// Add counts n of an outcome for the session: what a step gave, where
// Record counts that the step was taken. Tallies that are nil count nothing.
func (t *Tallies) Add(sess et.Session, outcome, n int) {
	if t != nil && n > 0 {
		t.add(sess.ID(), sess.Ctx(), outcome, n)
	}
}

// add counts n of an outcome for the session id, whose tally is logged when
// ctx is done.
func (t *Tallies) add(id uuid.UUID, ctx context.Context, outcome, n int) {
	if outcome < 0 || outcome >= t.outcomes {
		return
	}

	t.mu.Lock()
	c, ok := t.sessions[id]
	if !ok {
		c = &tally{counts: make([]int, t.outcomes)}
		t.sessions[id] = c
		go func() {
			defer Guard(nil, "tally: writing a session out")
			<-ctx.Done()
			t.flush(id, c)
		}()
	}
	t.mu.Unlock()

	c.mu.Lock()
	c.counts[outcome] += n
	c.mu.Unlock()
}

// flush logs the summary of one session and forgets its tally.
func (t *Tallies) flush(id uuid.UUID, c *tally) {
	t.mu.Lock()
	if t.sessions[id] != c {
		t.mu.Unlock()
		return
	}
	delete(t.sessions, id)
	t.mu.Unlock()

	c.mu.Lock()
	counts := append([]int(nil), c.counts...)
	c.mu.Unlock()

	msg, attrs := t.render(counts)
	if l := t.log(); l != nil && msg != "" {
		l.Info(msg, append([]any{"session", id.String()}, attrs...)...)
	}
}

// FlushAll logs the summary of every session still open, for when the plugin
// stops.
func (t *Tallies) FlushAll() {
	if t == nil {
		return
	}

	t.mu.Lock()
	open := make(map[uuid.UUID]*tally, len(t.sessions))
	for id, c := range t.sessions {
		open[id] = c
	}
	t.mu.Unlock()

	for id, c := range open {
		t.flush(id, c)
	}
}

// CountAttrs returns the counts that are not zero as log attributes, each
// named by the key at its place in keys.
func CountAttrs(keys []string, counts []int) []any {
	var attrs []any
	for i, n := range counts {
		if n != 0 && i < len(keys) {
			attrs = append(attrs, keys[i], n)
		}
	}
	return attrs
}
