// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"strconv"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
)

// What the cache holds for a session is dropped when the session ends, not
// kept until the cache is full; another session's writes are kept.
func TestWrittenCacheForgetsEndedSessions(t *testing.T) {
	ended, running := plugintest.NewSession(t), plugintest.NewSession(t)
	noteWrite(ended, "k", nil, time.Time{}, "1")
	noteWrite(running, "k", nil, time.Time{}, "1")

	ended.Kill()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, ok := recentWrite(ended.ID(), "k"); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the ended session's write is still cached")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, ok := recentWrite(running.ID(), "k"); !ok {
		t.Error("the running session's write was dropped")
	}

	written.Lock()
	defer written.Unlock()
	if written.watched[ended.ID()] {
		t.Error("the ended session is still watched")
	}
}

// A full cache makes room by dropping its oldest write, and keeps the others
// and what they involve.
func TestFullWrittenCacheDropsTheOldest(t *testing.T) {
	sess := plugintest.NewSession(t)
	at := time.Now()
	writtenNow = func() time.Time { return at }
	t.Cleanup(func() { writtenNow = time.Now; forgetSession(sess.ID()) })

	key := func(i int) string { return "full" + strconv.Itoa(i) }
	for i := range maxWrittenEntries + 1 {
		at = at.Add(time.Microsecond)
		noteWrite(sess, key(i), nil, time.Time{}, "hub", key(i))
	}

	if _, ok := recentWrite(sess.ID(), key(0)); ok {
		t.Error("the oldest write is still cached")
	}
	// other tests' sessions may hold a few entries too
	for _, i := range []int{maxWrittenEntries / 2, maxWrittenEntries - 1, maxWrittenEntries} {
		if _, ok := recentWrite(sess.ID(), key(i)); !ok {
			t.Errorf("write %d was dropped with the oldest", i)
		}
	}

	written.Lock()
	n, order := len(written.entries), len(written.order)
	_, oldest := written.involving[writtenKey{session: sess.ID(), key: key(0)}]
	hub := written.involving[writtenKey{session: sess.ID(), key: "hub"}]
	written.Unlock()
	if n > maxWrittenEntries || order < n {
		t.Errorf("%d entries and %d in order, want at most %d", n, order, maxWrittenEntries)
	}
	if oldest || len(hub) == 0 || hub[0] == key(0) || hub[len(hub)-1] != key(maxWrittenEntries) {
		t.Error("the entities' writes do not match those cached")
	}

	// expired writes are dropped as others are made
	at = at.Add(writtenFor + time.Second)
	noteWrite(sess, "after", nil, time.Time{}, "hub")
	written.Lock()
	hub = written.involving[writtenKey{session: sess.ID(), key: "hub"}]
	written.Unlock()
	if len(hub) != 1 || hub[0] != "after" {
		t.Errorf("%d expired writes are still kept", len(hub)-1)
	}
}

// Dropping what an entity is involved in leaves nothing of it under the
// other entities of those writes.
func TestForgottenEntityLeavesNoWrites(t *testing.T) {
	sess := plugintest.NewSession(t)
	noteWrite(sess, "edge", nil, time.Time{}, "1", "2")
	noteWrite(sess, "other", nil, time.Time{}, "2")
	forgetEntity(sess.ID(), "1")

	written.Lock()
	defer written.Unlock()
	if keys := written.involving[writtenKey{session: sess.ID(), key: "2"}]; len(keys) != 1 || keys[0] != "other" {
		t.Errorf("the other entity's writes = %v", keys)
	}
}
