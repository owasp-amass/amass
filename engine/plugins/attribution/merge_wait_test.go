// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attribution

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/owasp-amass/amass/v5/config"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/review"
	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
)

// A merge waits while another enumeration on the engine still has work: it
// could be writing to an organization the merge would delete.
// mergeWaitTimeout is deliberately generous. The background merge watchers
// finish in well under a second on a development machine, but a loaded CI runner
// can be an order of magnitude slower, so a tight deadline turns ordinary
// slowness into a spurious failure. awaitBackgroundZero returns as soon as the
// work is done, so a healthy run never pays this timeout.
const mergeWaitTimeout = 120 * time.Second

// awaitBackgroundZero waits for every session's background work to reach zero,
// then returns; on timeout it fails with each session's remaining count.
func awaitBackgroundZero(t *testing.T, sessions ...*fakeSession) {
	t.Helper()

	deadline := time.Now().Add(mergeWaitTimeout)
	for time.Now().Before(deadline) {
		pending := false
		for _, s := range sessions {
			if s.stats.Background() != 0 {
				pending = true
				break
			}
		}
		if !pending {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}

	counts := make([]string, len(sessions))
	for i, s := range sessions {
		counts[i] = fmt.Sprintf("session[%d] background=%d", i, s.stats.Background())
	}
	t.Fatalf("merge watchers did not finish within %s: %s", mergeWaitTimeout, strings.Join(counts, ", "))
}

func TestMergesWaitForOtherSessions(t *testing.T) {
	db, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "concurrent.db"))
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = db.Close() }()

	ents := seedDuplicates(t, db)
	journal := filepath.Join(t.TempDir(), "review.jsonl")
	env := map[string]string{"AMASS_REVIEW_JOURNAL": journal, "AMASS_ATTRIBUTION": config.AttributionAuto}
	p := NewAttribution().(*plugin)
	p.lookup = func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	p.quiet, p.maxWait, p.mergeCheck = 50*time.Millisecond, time.Second, 10*time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	session := func(total, completed int) *fakeSession {
		s := &fakeSession{id: uuid.New(), ctx: ctx, cfg: config.NewConfig(), db: db,
			scope: &fakeScope{org: "none"}, backlog: &fakeBacklog{}, stats: &et.SessionStats{}}
		s.stats.WorkItemsTotal, s.stats.WorkItemsCompleted = total, completed
		return s
	}

	// The other enumeration starts first and is still busy.
	busy := session(50, 10)
	if p.tracker(busy) == nil {
		t.Fatal("attribution is off")
	}

	done := session(1, 1)
	dtr := p.tracker(done)
	if dtr == nil {
		t.Fatal("attribution is off")
	}
	touchOrgs(dtr, ents)

	time.Sleep(200 * time.Millisecond)
	for _, uid := range []string{"globalsign:1", "globalsign:2"} {
		if _, err := db.FindEntityById(context.Background(), ents[uid].ID); err != nil {
			t.Fatalf("merged while another enumeration still had work: %s is gone", uid)
		}
	}
	if n := done.stats.Background(); n != 1 {
		t.Fatalf("the drained session's watcher stopped waiting: background work = %d", n)
	}

	// The other enumeration finishes its work. A finished session stays
	// drained (remainder 0) even after its own watcher exits, so neither
	// watcher sees the other flip back to busy and wait out othersWait.
	busy.stats.Lock()
	busy.stats.WorkItemsTotal, busy.stats.WorkItemsCompleted = 11, 11
	busy.stats.Unlock()

	awaitBackgroundZero(t, done, busy)

	_, err1 := db.FindEntityById(context.Background(), ents["globalsign:1"].ID)
	_, err2 := db.FindEntityById(context.Background(), ents["globalsign:2"].ID)
	if (err1 == nil) == (err2 == nil) {
		t.Fatalf("want exactly one GlobalSign left after both drained: %v, %v", err1, err2)
	}
}

// A long enumeration elsewhere must not hold a drained session open: in
// journal mode nothing is written, so the proposals are recorded at once,
// and in auto mode they are recorded without being applied once the wait
// for the other sessions runs out.
func TestBusyOtherSessionsDoNotHoldADrainedSession(t *testing.T) {
	for _, mode := range []string{config.AttributionJournal, config.AttributionAuto} {
		t.Run(mode, func(t *testing.T) {
			db, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "busy.db"))
			if err != nil {
				t.Fatal(err)
			}

			defer func() { _ = db.Close() }()

			ents := seedDuplicates(t, db)
			journal := filepath.Join(t.TempDir(), "review.jsonl")
			env := map[string]string{"AMASS_REVIEW_JOURNAL": journal, "AMASS_ATTRIBUTION": mode}
			p := NewAttribution().(*plugin)
			p.lookup = func(k string) (string, bool) { v, ok := env[k]; return v, ok }
			p.quiet, p.maxWait, p.mergeCheck = 50*time.Millisecond, time.Second, 10*time.Millisecond
			p.othersWait = 200 * time.Millisecond

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			session := func(total, completed int) *fakeSession {
				s := &fakeSession{id: uuid.New(), ctx: ctx, cfg: config.NewConfig(), db: db,
					scope: &fakeScope{org: "none"}, backlog: &fakeBacklog{}, stats: &et.SessionStats{}}
				s.stats.WorkItemsTotal, s.stats.WorkItemsCompleted = total, completed
				return s
			}

			// The other enumeration stays busy throughout.
			if p.tracker(session(50, 10)) == nil {
				t.Fatal("attribution is off")
			}

			done := session(1, 0)
			dtr := p.tracker(done)
			if dtr == nil {
				t.Fatal("attribution is off")
			}
			touchOrgs(dtr, ents)

			awaitBackgroundZero(t, done)

			for uid, e := range ents {
				if _, err := db.FindEntityById(context.Background(), e.ID); err != nil {
					t.Errorf("merged while another enumeration was writing: %s is gone", uid)
				}
			}

			entries, err := review.OpenJournal(journal, db).DuplicateEntries()
			if err != nil || len(entries) != 2 {
				t.Fatalf("proposals were not recorded: %+v, %v", entries, err)
			}
		})
	}
}
