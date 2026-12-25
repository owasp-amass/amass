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

// maxWrittenEntries bounds the cache; when it is full, the oldest write makes
// room for the new one.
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
	// ids are the entities the write involves, the keys of written.involving
	ids []string
}

// writtenRef is a write's place in the order they were made. It is out of
// date once its entry is gone or written again.
type writtenRef struct {
	key writtenKey
	at  time.Time
}

// written holds the session's recent writes, per session: sessions can use
// different databases. involving lists, for a session and an entity ID, the
// keys of the writes that involve the entity, so they are forgotten when the
// session deletes it (forgetEntity).
var written = struct {
	sync.Mutex
	entries   map[writtenKey]writtenEntry
	involving map[writtenKey][]string
	// order lists the writes, oldest first, so the ones to drop are found
	// without a look at the others
	order []writtenRef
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
	dropOldWrites(now)

	wk := writtenKey{session: session, key: key}
	if prev, ok := written.entries[wk]; ok {
		ids = prev.ids
	} else {
		for _, id := range ids {
			ik := writtenKey{session: session, key: id}
			written.involving[ik] = append(written.involving[ik], key)
		}
	}
	written.entries[wk] = writtenEntry{at: now, edge: edge, seen: seen, ids: ids}
	written.order = append(written.order, writtenRef{key: wk, at: now})
}

// dropOldWrites drops the writes no longer used, and the oldest others while
// the cache is full. Each write is dropped once, so what a new write costs
// does not grow with the cache. It is called with the cache locked.
func dropOldWrites(now time.Time) {
	n := 0
	for _, ref := range written.order {
		e, ok := written.entries[ref.key]
		current := ok && e.at.Equal(ref.at)
		if current && now.Sub(ref.at) <= writtenFor && len(written.entries) < maxWrittenEntries {
			break
		}
		if current {
			dropWrite(ref.key, e)
		}
		n++
	}
	// the slice is appended to, and so moved to a new array without the
	// dropped part, before it grows past twice what it holds
	clear(written.order[:n])
	written.order = written.order[n:]
}

// dropWrite drops a write and its mention under the entities it involves. It
// is called with the cache locked.
func dropWrite(wk writtenKey, e writtenEntry) {
	delete(written.entries, wk)
	for _, id := range e.ids {
		ik := writtenKey{session: wk.session, key: id}
		keys := written.involving[ik]
		switch i := slices.Index(keys, wk.key); {
		case i < 0:
		case len(keys) == 1:
			delete(written.involving, ik)
		case i == 0: // the oldest, as nearly always
			written.involving[ik] = keys[1:]
		default:
			written.involving[ik] = slices.Delete(keys, i, i+1)
		}
	}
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
	// a row stored again after it was deleted can have another ID
	if !slices.Contains(e.ids, ent.ID) {
		ik := writtenKey{session: session, key: ent.ID}
		written.involving[ik] = append(written.involving[ik], key)
		e.ids = append(slices.Clone(e.ids), ent.ID)
	}
	written.entries[wk] = e
}

// forgetEntity drops the session's cached writes that involve the entity, so
// a write involving it after the session deleted it is sent to the database
// and fails there, not answered from the cache, and notes that the session
// removed it.
func forgetEntity(session uuid.UUID, id string) {
	written.Lock()
	defer written.Unlock()

	ik := writtenKey{session: session, key: id}
	for _, key := range slices.Clone(written.involving[ik]) {
		wk := writtenKey{session: session, key: key}
		if e, ok := written.entries[wk]; ok {
			dropWrite(wk, e)
		}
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
