// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package flighthistory

import (
	"context"
	"sync"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
)

// turn lets one lookup at a time ask about an aircraft. It is dropped when no
// lookup has it or waits for it.
type turn struct {
	taken   chan struct{} // holds one value while a lookup has the turn
	lookups int
}

// turn waits until no other lookup of the engine asks about the registration,
// so that two sessions do not both pay for the months the first one stores. It
// returns the function that ends the turn, or false when the session ended
// before the turn came.
func (p *plugin) turn(ctx context.Context, registration string) (func(), bool) {
	p.mu.Lock()
	t, ok := p.turns[registration]
	if !ok {
		t = &turn{taken: make(chan struct{}, 1)}
		p.turns[registration] = t
	}
	t.lookups++
	p.mu.Unlock()

	leave := func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if t.lookups--; t.lookups == 0 {
			delete(p.turns, registration)
		}
	}
	select {
	case t.taken <- struct{}{}:
		return func() { <-t.taken; leave() }, true
	case <-ctx.Done():
		leave()
		return nil, false
	}
}

// answers is what FlightAware answered a session about an aircraft and is not
// stored yet. A lookup that was put off half way is made again in the same
// session, and does not ask again for what is here. Only the lookup that has
// the aircraft's turn reads or changes it.
type answers struct {
	// shown says that the aircraft is not hidden at its owner's request
	shown bool
	// over is why there is nothing more to ask about the aircraft
	over error
	// months are the windows read so far of each month
	months map[string]map[window]*pages
}

// pages is what was read of the flights of a window.
type pages struct {
	landed map[airportCodes]int
	done   bool
	// cursor is the next page's, given at the time FlightAware answered it
	cursor string
	given  time.Time
}

// keep adds a window of which a page was read.
func (a *answers) keep(month string, w window, read *pages) {
	if a.months[month] == nil {
		a.months[month] = map[window]*pages{}
	}
	a.months[month][w] = read
}

// budget is what a session has asked FlightAware, for every aircraft together.
type budget struct {
	mu       sync.Mutex
	requests int
	// closed says that nothing more is asked in the session: its limit is
	// reached, or FlightAware refused the key
	closed bool
	// aircraft are the answers that are kept, by registration. Each part of
	// them is the answer to a request, so the session's limit bounds them.
	aircraft map[string]*answers
}

// close ends the session's requests and reports whether they were still open,
// so that the reason is logged once.
func (b *budget) close() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	open := !b.closed
	b.closed = true
	return open
}

// answers returns what the session was already answered about the aircraft.
func (b *budget) answers(registration string) *answers {
	b.mu.Lock()
	defer b.mu.Unlock()
	if a, ok := b.aircraft[registration]; ok {
		return a
	}
	return &answers{months: map[string]map[window]*pages{}}
}

// keep keeps the answers for the session, or with nil drops them.
func (b *budget) keep(registration string, a *answers) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if a == nil {
		delete(b.aircraft, registration)
		return
	}
	b.aircraft[registration] = a
}

// budget returns the session's budget, made on first use and dropped when the
// session ends.
func (p *plugin) budget(sess et.Session) *budget {
	p.mu.Lock()
	defer p.mu.Unlock()

	id := sess.ID()
	if b, ok := p.budgets[id]; ok {
		return b
	}
	b := &budget{aircraft: map[string]*answers{}}
	p.budgets[id] = b
	context.AfterFunc(sess.Ctx(), func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		delete(p.budgets, id)
	})
	return b
}
