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
