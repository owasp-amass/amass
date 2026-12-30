// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package flighthistory

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/net/pacer"
	"github.com/owasp-amass/asset-db/repository"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// putOff makes the pacer put off, unsent, the requests that when chooses.
func putOff(sess *plugintest.Session, when func(*http.Request) bool) {
	web := sess.Web()
	sess.Clients().General = &http.Client{Transport: tripper(func(r *http.Request) (*http.Response, error) {
		if when(r) {
			return nil, &pacer.PutOff{Host: host, Reason: pacer.PutOffSlowed, Until: today}
		}
		return web.RoundTrip(r)
	})}
}

// manyFlights are 32 flights in three days, which take three pages.
func manyFlights(t *testing.T) []map[string]any {
	var out []map[string]any
	for i := range 32 {
		off := at(t, "11-10 00:00").Add(time.Duration(i) * 2 * time.Hour)
		out = append(out, flown(off, off.Add(time.Hour), "ZZA1"))
	}
	return out
}

// A lookup that is put off, between two windows or two pages, goes on where it
// stopped when the engine calls the handler again: no request is made twice.
func TestPutOffLookupGoesOnWhereItStopped(t *testing.T) {
	p, sess, _ := faSession(t, append(manyFlights(t), flown(at(t, "10-10 10:00"), at(t, "10-10 12:00"), "ZZA2"))...)
	tries, off := 0, 0
	putOff(sess, func(*http.Request) bool {
		if tries++; tries%4 != 0 {
			return false
		}
		off++
		return true
	})
	ent := aircraft(t, sess, "N0AC1")
	for calls := 0; !marked(p, sess, ent); calls++ {
		if calls == 10 {
			t.Fatal("the lookup does not come to an end")
		}
		run(t, p, sess, ent)
	}

	same(t, months(t, sess, ent), map[string]string{"2026-11": "ZZA1:32", "2026-10": "ZZA2:1"})
	if n := billed(sess); n != 13 || off < 3 || p.budget(sess).requests != 13 {
		t.Errorf("made %d requests after %d put off, and counted %d", n, off, p.budget(sess).requests)
	}
	seen := map[string]bool{}
	for _, r := range sess.Web().Requests() {
		if seen[r] {
			t.Errorf("asked twice: %s", r)
		}
		seen[r] = true
	}
	if n := len(p.budget(sess).aircraft); n != 0 {
		t.Errorf("the answers of %d aircraft are kept though every month is stored", n)
	}
}

// A next page that can no longer be asked for makes its window start over,
// counting no landing twice.
func TestOldCursorStartsTheWindowOver(t *testing.T) {
	p, sess, _ := faSession(t, manyFlights(t)...)
	once := false
	putOff(sess, func(r *http.Request) bool {
		if once || r.URL.Query().Get("cursor") == "" {
			return false
		}
		once = true
		return true
	})
	ent := aircraft(t, sess, "N0AC1")
	run(t, p, sess, ent)
	p.now = func() time.Time { return today.Add(10 * time.Minute) }
	run(t, p, sess, ent)
	same(t, months(t, sess, ent), map[string]string{"2026-11": "ZZA1:32", "2026-10": ""})
	if n := billed(sess); n != 14 {
		t.Errorf("made %d requests, want the window's first page twice and the others once", n)
	}
}

// brokenDB does not store a month while broken is set.
type brokenDB struct {
	repository.Repository
	broken bool
}

func (b *brokenDB) CreateEntityProperty(ctx context.Context, ent *dbt.Entity, p oam.Property) (*dbt.EntityTag, error) {
	if b.broken && p.Name() == graph.VisitsProperty {
		return nil, errors.New("an example failure")
	}
	return b.Repository.CreateEntityProperty(ctx, ent, p)
}

// A month that was answered but could not be stored is not paid for again in
// the session.
func TestAnswersOutliveAFailedWrite(t *testing.T) {
	p, sess, _ := faSession(t)
	db := &brokenDB{broken: true}
	sess.WrapDB(func(r repository.Repository) repository.Repository {
		db.Repository = r
		return db
	})
	ent := aircraft(t, sess, "N0AC1")
	run(t, p, sess, ent)
	if len(months(t, sess, ent)) != 0 || marked(p, sess, ent) {
		t.Error("a month that was not stored counts as asked")
	}
	db.broken = false
	run(t, p, sess, ent)
	same(t, months(t, sess, ent), map[string]string{"2026-11": "", "2026-10": ""})
	if n := billed(sess); n != 11 {
		t.Errorf("made %d requests", n)
	}
}

// shareDB gives a session the database of the first.
func shareDB(first, sess *plugintest.Session) {
	sess.WrapDB(func(repository.Repository) repository.Repository { return first.DB() })
}

// lookups returns how many lookups have or wait for the aircraft's turn.
func lookups(p *plugin, registration string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if t := p.turns[registration]; t != nil {
		return t.lookups
	}
	return 0
}

// waitFor waits up to a second for ok, and reports whether it came true.
func waitFor(ok func() bool) bool {
	for range 200 {
		if ok() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return ok()
}

// atOnce has two sessions ask about the aircraft at the same time: the second
// begins when the first has made a request, which is answered once the second
// waits, or after a second when it does not.
func atOnce(t *testing.T, p *plugin, first, second *plugintest.Session, ent1, ent2 *dbt.Entity) {
	t.Helper()
	began := make(chan struct{})
	var once sync.Once
	putOff(first, func(*http.Request) bool {
		once.Do(func() {
			close(began)
			waitFor(func() bool { return lookups(p, "N0AC1") == 2 })
		})
		return false
	})

	done := make(chan struct{})
	go func() {
		defer close(done)
		<-began
		run(t, p, second, ent2)
	}()
	run(t, p, first, ent1)
	<-done
	if n := lookups(p, "N0AC1"); n != 0 {
		t.Errorf("%d lookups still have a turn", n)
	}
}

// Two sessions of one database that ask about an aircraft at once pay for it
// once: the second waits, and finds the months the first stored.
func TestSessionsTakeTurns(t *testing.T) {
	p, first, _ := faSession(t)
	_, second, _ := faSession(t)
	shareDB(first, second)
	ent := aircraft(t, first, "N0AC1")
	atOnce(t, p, first, second, ent, ent)
	if a, b := billed(first), billed(second); a != 11 || b != 0 {
		t.Errorf("made %d and %d requests, want 11 in all", a, b)
	}
	same(t, months(t, first, ent), map[string]string{"2026-11": "", "2026-10": ""})
}

// A session with another database does not have what the first one stored, so
// it asks for itself.
func TestSessionsWithTheirOwnDatabases(t *testing.T) {
	p, first, _ := faSession(t)
	_, second, _ := faSession(t)
	ent1, ent2 := aircraft(t, first, "N0AC1"), aircraft(t, second, "N0AC1")
	atOnce(t, p, first, second, ent1, ent2)
	if a, b := billed(first), billed(second); a != 11 || b != 11 {
		t.Errorf("made %d and %d requests, want 11 each", a, b)
	}
	for sess, ent := range map[*plugintest.Session]*dbt.Entity{first: ent1, second: ent2} {
		same(t, months(t, sess, ent), map[string]string{"2026-11": "", "2026-10": ""})
	}
}

// A lookup that waits for its turn stops waiting when its session ends, and
// what is kept of a session goes with it.
func TestSessionEndsWhileWaiting(t *testing.T) {
	p, sess, _ := faSession(t)
	ent := aircraft(t, sess, "N0AC1")
	putOff(sess, func(r *http.Request) bool { return r.URL.Query().Get("start") != "" })
	run(t, p, sess, ent)
	if len(p.budget(sess).aircraft) != 1 {
		t.Error("the answer that was paid for is not kept")
	}

	end, _ := p.turn(context.Background(), "N0AC1")
	done := make(chan struct{})
	go func() {
		defer close(done)
		run(t, p, sess, ent)
	}()
	if !waitFor(func() bool { return lookups(p, "N0AC1") == 2 }) {
		t.Error("the lookup does not wait for its turn")
	}
	sess.Kill()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the lookup still waits after its session ended")
	}
	end()
	if n := billed(sess); n != 1 || lookups(p, "N0AC1") != 0 {
		t.Errorf("made %d requests, and %d lookups still have a turn", n, lookups(p, "N0AC1"))
	}
	if !waitFor(func() bool { p.mu.Lock(); defer p.mu.Unlock(); return len(p.budgets) == 0 }) {
		t.Error("the session's answers are kept after its end")
	}
}
