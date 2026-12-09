// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"context"
	"testing"

	"github.com/google/uuid"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// While the backlog's counts cannot be read, the session's stats keep their
// last values instead of reading zero of zero, which would make the session
// look finished to the run's watcher and drained to the plugins.
func TestCalculateStatsKeepsCountsWhenUnreadable(t *testing.T) {
	f := newFlakyQueue(t)
	qs := newQueueStore(f, "job")
	qs.fresh = 0 // read the counts every time
	t.Cleanup(func() { _ = qs.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := &Session{id: uuid.New(), ctx: ctx, stats: new(et.SessionStats)}
	s.backlog = &sessionBacklog{session: s, db: qs}

	for _, id := range []string{"1", "2", "3"} {
		if err := qs.Enqueue(ctx, oam.FQDN, id); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := qs.ClaimNext(ctx, oam.FQDN, "w:FQDN", 1, 0); err != nil || len(got) != 1 {
		t.Fatalf("claimed %v, %v", got, err)
	}
	if err := qs.Ack(ctx, "1", "w:FQDN"); err != nil {
		t.Fatal(err)
	}

	read := func() (int, int) {
		s.stats.RLock()
		defer s.stats.RUnlock()
		return s.stats.WorkItemsCompleted, s.stats.WorkItemsTotal
	}
	s.calculateStats()
	if c, n := read(); c != 1 || n != 3 {
		t.Fatalf("stats = %d of %d, want 1 of 3", c, n)
	}

	f.failCounts.Store(true)
	s.calculateStats()
	if c, n := read(); c != 1 || n != 3 {
		t.Errorf("while the counts cannot be read, stats = %d of %d; want the last 1 of 3", c, n)
	}
	if !s.statsFailing.Load() {
		t.Error("the failure was not noted")
	}

	f.failCounts.Store(false)
	if err := qs.Enqueue(ctx, oam.FQDN, "4"); err != nil {
		t.Fatal(err)
	}
	s.calculateStats()
	if c, n := read(); c != 1 || n != 4 {
		t.Errorf("once the counts are read again, stats = %d of %d; want 1 of 4", c, n)
	}
	if s.statsFailing.Load() {
		t.Error("the failure is still noted after the counts were read")
	}
}
