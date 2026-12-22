// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"crypto/sha256"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"
	et "github.com/owasp-amass/amass/v5/engine/types"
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
	// entity and sum are set for an asset (noteAsset): the entity the
	// write returned, and the digest of the content written
	entity *dbt.Entity
	sum    [sha256.Size]byte
}

// written holds the session's recent writes, per session: sessions can use
// different databases. involving lists, for a session and an entity ID, the
// keys of the writes that involve the entity, so they are forgotten when the
// session deletes it (forgetEntity).
var written = struct {
	sync.Mutex
	entries   map[writtenKey]writtenEntry
	involving map[writtenKey][]string
	// removed holds, for a session, the IDs of the entities it deleted, so
	// a write that reaches one afterwards is known for what it is
	// (entityRemoved). It is emptied when it reaches maxWrittenEntries.
	removed map[writtenKey]bool
	// watched are the sessions whose writes are dropped when they end
	// (watchWrites)
	watched map[uuid.UUID]bool
}{entries: map[writtenKey]writtenEntry{}, involving: map[writtenKey][]string{}, removed: map[writtenKey]bool{},
	watched: map[uuid.UUID]bool{}}

// watchWrites drops what the cache holds for the session when it ends: an
// ended session writes nothing more, and its entries would otherwise stay
// until the cache is full. It is called with the cache locked.
func watchWrites(sess et.Session) {
	id := sess.ID()
	if written.watched[id] || sess.Ctx() == nil {
		return
	}

	written.watched[id] = true
	context.AfterFunc(sess.Ctx(), func() { forgetSession(id) })
}

// forgetSession drops everything the cache holds for the session.
func forgetSession(session uuid.UUID) {
	written.Lock()
	defer written.Unlock()

	for k := range written.entries {
		if k.session == session {
			delete(written.entries, k)
		}
	}
	for k := range written.involving {
		if k.session == session {
			delete(written.involving, k)
		}
	}
	for k := range written.removed {
		if k.session == session {
			delete(written.removed, k)
		}
	}
	delete(written.watched, session)
}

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
// returned, if any, the stored row's last-seen time, and the IDs of the
// entities it involves.
func noteWrite(sess et.Session, key string, edge *dbt.Edge, seen time.Time, ids ...string) {
	written.Lock()
	defer written.Unlock()

	watchWrites(sess)
	session := sess.ID()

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
		// keep only the keys still cached
		for k, keys := range written.involving {
			keys = slices.DeleteFunc(keys, func(key string) bool {
				_, ok := written.entries[writtenKey{session: k.session, key: key}]
				return !ok
			})
			if len(keys) == 0 {
				delete(written.involving, k)
			} else {
				written.involving[k] = keys
			}
		}
	}

	wk := writtenKey{session: session, key: key}
	if _, ok := written.entries[wk]; !ok {
		for _, id := range ids {
			ik := writtenKey{session: session, key: id}
			written.involving[ik] = append(written.involving[ik], key)
		}
	}
	written.entries[wk] = writtenEntry{at: now, edge: edge, seen: seen}
}

// noteAsset records that the session stored an asset under key: the entity
// the write returned and the digest of the content written, so that the same
// content stored again within writtenFor is answered with the entity and
// not written. The time of an earlier write under key still within
// writtenFor is kept, so the database is written again when that ends.
func noteAsset(sess et.Session, key string, ent *dbt.Entity, sum [sha256.Size]byte) {
	session := sess.ID()
	if _, ok := recentWrite(session, key); !ok {
		noteWrite(sess, key, nil, time.Time{}, ent.ID)
	}

	written.Lock()
	defer written.Unlock()

	wk := writtenKey{session: session, key: key}
	e, ok := written.entries[wk]
	if !ok {
		return
	}
	e.entity, e.sum = ent, sum
	written.entries[wk] = e

	// a row stored again after it was deleted can have another ID
	ik := writtenKey{session: session, key: ent.ID}
	if !slices.Contains(written.involving[ik], key) {
		written.involving[ik] = append(written.involving[ik], key)
	}
}

// forgetEntity drops the session's cached writes that involve the entity, so
// a write involving it after the session deleted it is sent to the database
// and fails there, not answered from the cache, and notes that the session
// removed it.
func forgetEntity(session uuid.UUID, id string) {
	written.Lock()
	defer written.Unlock()

	ik := writtenKey{session: session, key: id}
	for _, key := range written.involving[ik] {
		delete(written.entries, writtenKey{session: session, key: key})
	}
	delete(written.involving, ik)

	if len(written.removed) >= maxWrittenEntries {
		written.removed = map[writtenKey]bool{}
	}
	written.removed[ik] = true
}

// entityRemoved reports whether the session deleted one of the entities.
func entityRemoved(session uuid.UUID, ids ...string) bool {
	written.Lock()
	defer written.Unlock()

	for _, id := range ids {
		if written.removed[writtenKey{session: session, key: id}] {
			return true
		}
	}
	return false
}

// DeleteEntity deletes an entity through the session's database and forgets
// the session's cached writes that involve it.
func DeleteEntity(ctx context.Context, sess et.Session, id string) error {
	err := sess.DB().DeleteEntity(ctx, id)
	forgetEntity(sess.ID(), id)
	WriteFailed(sess, "delete", err)
	return err
}
