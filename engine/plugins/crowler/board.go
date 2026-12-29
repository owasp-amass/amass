// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crowler

import (
	"context"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
)

// roundTimeout bounds one request of a round.
const roundTimeout = 30 * time.Second

// board asks the CROWler after the Sources that are waited for, together:
// one request a round for all the Sources under one domain, however many
// sites wait, in place of one request a round for each site.
type board struct {
	mu      sync.Mutex
	waiting map[uint64]*watcher
	going   bool
}

// watcher is one Source that is waited for.
type watcher struct {
	// under is what the Source's URL holds that its round asks by
	under string
	// news holds the latest report not yet read
	news chan Report
}

// Report is a round's word on a Source: how it stands, that the CROWler no
// longer holds it (Gone), or that the round could not ask (Err).
type Report struct {
	Source Source
	Gone   bool
	Err    error
}

// Watch reports how the Source stands, every pollEvery, until stop is
// called. under is what the Source's URL holds that it is asked by, the
// site's registered domain: Sources watched under the same are asked after
// in one request. A report not read when the next is due is replaced by it.
func (c *Client) Watch(id uint64, under string) (news <-chan Report, stop func()) {
	b := &c.board
	w := &watcher{under: under, news: make(chan Report, 1)}

	b.mu.Lock()
	if b.waiting == nil {
		b.waiting = map[uint64]*watcher{}
	}
	b.waiting[id] = w
	if !b.going {
		b.going = true
		go func() {
			defer support.Guard(nil, "CROWler: rounds of the board")
			b.rounds(c)
		}()
	}
	b.mu.Unlock()

	return w.news, func() {
		b.mu.Lock()
		if b.waiting[id] == w {
			delete(b.waiting, id)
		}
		b.mu.Unlock()
	}
}

// rounds asks after the watched Sources until none is left.
func (b *board) rounds(c *Client) {
	t := time.NewTicker(pollEvery)
	defer t.Stop()

	for range t.C {
		b.mu.Lock()
		if len(b.waiting) == 0 {
			b.going = false
			b.mu.Unlock()
			return
		}
		groups := map[string][]uint64{}
		for id, w := range b.waiting {
			groups[w.under] = append(groups[w.under], id)
		}
		b.mu.Unlock()

		for under, ids := range groups {
			ctx, cancel := context.WithTimeout(context.Background(), roundTimeout)
			srcs, err := c.Statuses(ctx, under)
			cancel()

			found := make(map[uint64]Source, len(srcs))
			for _, s := range srcs {
				found[s.ID] = s
			}
			for _, id := range ids {
				s, ok := found[id]
				b.tell(id, Report{Source: s, Gone: err == nil && !ok, Err: err})
			}
		}
	}
}

// tell gives a watcher its Source's report, in place of one it has not read.
func (b *board) tell(id uint64, r Report) {
	b.mu.Lock()
	defer b.mu.Unlock()

	w := b.waiting[id]
	if w == nil {
		return
	}
	select {
	case <-w.news:
	default:
	}
	w.news <- r
}
