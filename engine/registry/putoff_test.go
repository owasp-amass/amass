// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/net/pacer"
	oam "github.com/owasp-amass/open-asset-model"
)

// shortPutOffWaits makes the waits before a call put off is made again a
// few milliseconds, for the test.
func shortPutOffWaits(t *testing.T) {
	t.Helper()
	lo, hi := minPutOffWait, maxPutOffWait
	minPutOffWait, maxPutOffWait = time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { minPutOffWait, maxPutOffWait = lo, hi })
}

// putOffRegistry has one handler whose data source puts off its first
// putOff calls, as the pacer does, and drops the error, as most plugins do.
func putOffRegistry(t *testing.T, putOff int64, calls *atomic.Int64) *registry {
	t.Helper()
	r := NewRegistry(slog.New(slog.NewTextHandler(io.Discard, nil))).(*registry)
	if err := r.RegisterHandler(&et.Handler{Plugin: &fakePlugin{"Source"}, Name: "Source-IPAddress", Position: 5,
		MaxInstances: 1, Transforms: []string{string(oam.Service)}, EventType: oam.IPAddress,
		Callback: func(e *et.Event) error {
			if calls.Add(1) <= putOff {
				pacer.Notify(e.Session.Ctx(), &pacer.PutOff{Host: "api.source.example", Reason: pacer.PutOffPaused,
					Until: time.Now()})
			}
			return nil
		}}); err != nil {
		t.Fatal(err)
	}
	return r
}

// waitFor waits for cond, failing the test after a while.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s did not happen", what)
		}
	}
}

// A handler call a data source put off is made again once the source can be
// asked, the wait counting as the session's background work, even when the
// plugin dropped the source's error; the event itself leaves the pipeline.
func TestPutOffCallIsMadeAgain(t *testing.T) {
	shortPutOffWaits(t)
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	var calls atomic.Int64
	r := putOffRegistry(t, 1, &calls)

	out, _ := runEvents(t, r, sess, 1)
	if out[0].Error != nil {
		t.Errorf("a call put off is not an error: %v", out[0].Error)
	}
	waitFor(t, "the second call", func() bool { return calls.Load() == 2 && sess.Stats().Background() == 0 })
	time.Sleep(30 * time.Millisecond)
	if calls.Load() != 2 {
		t.Errorf("calls %d, want 2: a call that was not put off is not made again", calls.Load())
	}

	c := et.EventTallyFrom(sess.Ctx()).Counts()["Source"]
	if c.PutOff != 1 || c.Retried != 1 || c.GaveUp != 0 || c.Ran != 0 {
		t.Errorf("tally %+v", c)
	}
}

// A source that keeps putting the call off is asked putOffRetries more
// times, and then the event is counted as given up.
func TestPutOffCallGivesUpAfterItsRetries(t *testing.T) {
	shortPutOffWaits(t)
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	var calls atomic.Int64
	r := putOffRegistry(t, 1000, &calls)

	runEvents(t, r, sess, 1)
	tally := et.EventTallyFrom(sess.Ctx())
	waitFor(t, "giving up", func() bool { return tally.Counts()["Source"].GaveUp == 1 })
	if calls.Load() != 1+putOffRetries || sess.Stats().Background() != 0 {
		t.Errorf("calls %d, background %d", calls.Load(), sess.Stats().Background())
	}
	if c := tally.Counts()["Source"]; c.PutOff != 1 || c.Retried != putOffRetries {
		t.Errorf("tally %+v", c)
	}
}

// A run does not stay open for a data source that refuses requests: once its
// other work was done for its background hold, the call is given up, and the
// run can end as finished.
func TestPutOffCallIsGivenUpAfterTheHold(t *testing.T) {
	check := putOffCheck
	putOffCheck = 5 * time.Millisecond
	t.Cleanup(func() { putOffCheck = check })

	sess := plugintest.NewSession(t)
	sess.TTL(60)
	hold := 20 * time.Millisecond
	sess.Config().BackgroundHold = &hold
	// one item of the run's own work, and the call that waits
	stats := sess.Stats()
	stats.Lock()
	stats.WorkItemsTotal = 2
	stats.Unlock()

	var calls atomic.Int64
	runEvents(t, putOffRegistry(t, 1, &calls), sess, 1)
	time.Sleep(100 * time.Millisecond)
	if stats.Background() != 1 {
		t.Fatal("the call was given up while the run had other work")
	}

	stats.Lock()
	stats.WorkItemsCompleted = 1
	stats.Unlock()
	waitFor(t, "giving up", func() bool { return stats.Background() == 0 })
	if c := et.EventTallyFrom(sess.Ctx()).Counts()["Source"]; calls.Load() != 1 || c.GaveUp != 1 || c.Retried != 0 {
		t.Errorf("calls %d, tally %+v", calls.Load(), c)
	}
}

// The session's end releases a call waiting to be made again.
func TestSessionEndReleasesAPutOffCall(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	var calls atomic.Int64
	r := putOffRegistry(t, 1, &calls)

	runEvents(t, r, sess, 1)
	if sess.Stats().Background() != 1 {
		t.Fatalf("background %d, want the waiting call", sess.Stats().Background())
	}
	sess.Kill()
	waitFor(t, "the release", func() bool { return sess.Stats().Background() == 0 })
	if calls.Load() != 1 || et.EventTallyFrom(sess.Ctx()).Counts()["Source"].Ended != 1 {
		t.Errorf("calls %d, tally %+v", calls.Load(), et.EventTallyFrom(sess.Ctx()).Counts()["Source"])
	}
}

// What became of each event at each handler is counted: a call that ran, one
// that failed, and one the configuration does not call for.
func TestEventOutcomesAreCounted(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	r := NewRegistry(slog.New(slog.NewTextHandler(io.Discard, nil))).(*registry)
	var a, b concurrency
	for _, h := range []*et.Handler{
		{Plugin: &fakePlugin{"Fine"}, Name: "Fine-IPAddress", Position: 3, MaxInstances: 1,
			Transforms: []string{string(oam.Service)}, EventType: oam.IPAddress, Callback: a.handler(0, nil)},
		{Plugin: &fakePlugin{"Broken"}, Name: "Broken-IPAddress", Position: 4, MaxInstances: 1,
			Transforms: []string{string(oam.Service)}, EventType: oam.IPAddress,
			Callback: b.handler(0, io.ErrUnexpectedEOF)},
	} {
		if err := r.RegisterHandler(h); err != nil {
			t.Fatal(err)
		}
	}

	runEvents(t, r, sess, 3)
	c := et.EventTallyFrom(sess.Ctx()).Counts()
	if c["Fine"].Ran != 3 || c["Broken"].Failed != 3 {
		t.Errorf("tally %+v", c)
	}
}

// stepMeta is what a test handler records on its event.
type stepMeta struct{ by string }

// What a handler records on its event (Meta) is seen by the handlers after
// it, as a DNS handler's record types are by the probes; a handler given a
// copy of the event does not lose it.
func TestHandlerMetaReachesLaterHandlers(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	r := NewRegistry(slog.New(slog.NewTextHandler(io.Discard, nil))).(*registry)
	register := func(name string, pos int, cb func(*et.Event) error) {
		t.Helper()
		if err := r.RegisterHandler(&et.Handler{Plugin: &fakePlugin{name}, Name: name + "-IPAddress",
			Position: pos, MaxInstances: 1, Transforms: []string{string(oam.Service)},
			EventType: oam.IPAddress, Callback: cb}); err != nil {
			t.Fatal(err)
		}
	}
	// the first sets Meta where the event had none; one beside it at the
	// same position records nothing
	var recorded atomic.Bool
	register("Records", 5, func(e *et.Event) error {
		e.Meta = &stepMeta{by: "Records"}
		recorded.Store(true)
		return nil
	})
	register("Beside", 5, func(*et.Event) error { return nil })
	var seen atomic.Value
	register("Reads", 6, func(e *et.Event) error {
		if m, ok := e.Meta.(*stepMeta); ok {
			seen.Store(m.by)
		}
		return nil
	})

	out, _ := runEvents(t, r, sess, 1)
	if out[0].Error != nil {
		t.Fatalf("the event failed: %v", out[0].Error)
	}
	if !recorded.Load() {
		t.Fatal("the first handler was not called")
	}
	if by, _ := seen.Load().(string); by != "Records" {
		t.Errorf("the later handler saw Meta from %q, want the earlier handler's", by)
	}
	if m, ok := out[0].Event.Meta.(*stepMeta); !ok || m.by != "Records" {
		t.Errorf("the event left the pipeline with Meta %v", out[0].Event.Meta)
	}
}
