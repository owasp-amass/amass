// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"sync"
	"time"

	"github.com/google/uuid"
	dbt "github.com/owasp-amass/asset-db/types"
)

// writtenFor is how long a write the session made is not sent again. The
// Asset Database leaves a row unchanged when an upsert within its touch
// window (asset-db's touch_window(), 5 minutes) changes nothing but the
// row's last-seen time, so a repeat of the same write within it stores
// nothing new. The margin keeps a skipped write inside the database's own
// window.
const writtenFor = 4*time.Minute + 30*time.Second

// maxWrittenEntries bounds the cache; expired entries are dropped when it is
// full, and it is emptied when they are not enough.
const maxWrittenEntries = 1 << 17

type writtenKey struct {
	session uuid.UUID
	key     string
}

// writtenEntry is a write the session made: when, and what it returned.
type writtenEntry struct {
	at   time.Time
	edge *dbt.Edge
	seen time.Time
}

// written holds the session's recent writes, per session: sessions can use
// different databases.
var written = struct {
	sync.Mutex
	entries map[writtenKey]writtenEntry
}{entries: map[writtenKey]writtenEntry{}}

// writtenNow is the clock the cache uses; tests replace it.
var writtenNow = time.Now

// recentWrite returns the session's write under key, when it was made within
// writtenFor.
func recentWrite(session uuid.UUID, key string) (writtenEntry, bool) {
	written.Lock()
	defer written.Unlock()

	e, ok := written.entries[writtenKey{session: session, key: key}]
	if !ok || writtenNow().Sub(e.at) > writtenFor {
		return writtenEntry{}, false
	}
	return e, true
}

// noteWrite records the session's write under key, with the edge it
// returned, if any, and the stored row's last-seen time.
func noteWrite(session uuid.UUID, key string, edge *dbt.Edge, seen time.Time) {
	written.Lock()
	defer written.Unlock()

	now := writtenNow()
	if len(written.entries) >= maxWrittenEntries {
		for k, e := range written.entries {
			if now.Sub(e.at) > writtenFor {
				delete(written.entries, k)
			}
		}
		if len(written.entries) >= maxWrittenEntries {
			written.entries = map[writtenKey]writtenEntry{}
		}
	}
	written.entries[writtenKey{session: session, key: key}] = writtenEntry{at: now, edge: edge, seen: seen}
}
