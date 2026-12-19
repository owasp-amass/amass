// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
)

// A job runs beside the pipeline as the session's background work, once per
// key however often it is queued; a run with nothing else left gets it only
// within its background hold.
func TestBackgroundLane(t *testing.T) {
	for _, tc := range []struct {
		hold time.Duration
		runs int32
	}{{20 * time.Minute, 1}, {0, 0}} {
		sess := plugintest.NewSession(t)
		sess.Config().BackgroundHold = &tc.hold

		release := make(chan struct{})
		var runs atomic.Int32
		work := func(context.Context) {
			runs.Add(1)
			<-release
		}
		l := NewBackgroundLane("test", time.Minute)
		l.Enqueue(sess, "example.com", "Test", "example.com", work)
		l.Enqueue(sess, "example.com", "Test", "example.com", work)
		if tc.runs > 0 && sess.Stats().Background() < 1 {
			t.Errorf("hold %s: the queued job is not background work", tc.hold)
		}

		close(release)
		for deadline := time.Now().Add(5 * time.Second); sess.Stats().Background() != 0; {
			if time.Now().After(deadline) {
				t.Fatalf("hold %s: the background work was not finished", tc.hold)
			}
			time.Sleep(10 * time.Millisecond)
		}
		// Without a hold the lane may skip the first job before the second
		// is queued, which is then a job of its own (skipped too): the key
		// is held only while its job waits or runs.
		done := sess.Stats().BackgroundDone()
		if runs.Load() != tc.runs || done < 1 || (tc.hold > 0 && done != 1) || done > 2 {
			t.Errorf("hold %s: ran %d times, %d units done", tc.hold, runs.Load(), done)
		}
	}
}

// A job queued for later counts as background work from the start and runs
// once its wait has passed.
func TestBackgroundLaneEnqueueAfter(t *testing.T) {
	hold := 20 * time.Minute
	sess := plugintest.NewSession(t)
	sess.Config().BackgroundHold = &hold

	var runs atomic.Int32
	l := NewBackgroundLane("test", time.Minute)
	l.EnqueueAfter(sess, "owasp.org", "Test", "owasp.org", 50*time.Millisecond, func(context.Context) { runs.Add(1) })
	if sess.Stats().Background() < 1 {
		t.Error("the waiting job is not background work")
	}
	for deadline := time.Now().Add(5 * time.Second); runs.Load() == 0 || sess.Stats().Background() != 0; {
		if time.Now().After(deadline) {
			t.Fatalf("ran %d times, %d background units left", runs.Load(), sess.Stats().Background())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// BackgroundGo starts its work at once, each with a worker of its own, counts
// it as the session's background work, and does not start work under a key
// that is still going.
func TestBackgroundGo(t *testing.T) {
	hold := 20 * time.Minute
	sess := plugintest.NewSession(t)
	sess.Config().BackgroundHold = &hold

	release := make(chan struct{})
	var going atomic.Int32
	work := func(context.Context) {
		going.Add(1)
		<-release
	}
	if !BackgroundGo(sess, "a.example.com", time.Minute, work) || !BackgroundGo(sess, "b.example.com", time.Minute, work) {
		t.Fatal("the work was not started")
	}
	if BackgroundGo(sess, "a.example.com", time.Minute, work) {
		t.Error("work under a key that is still going was started again")
	}
	// both are going together: neither waits for the other
	for deadline := time.Now().Add(5 * time.Second); going.Load() != 2; {
		if time.Now().After(deadline) {
			t.Fatalf("%d of 2 are going", going.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n := sess.Stats().Background(); n != 2 {
		t.Errorf("background work = %d, want 2", n)
	}
	if BackgroundHeld(sess) {
		t.Error("held with the hold not yet over")
	}

	close(release)
	for deadline := time.Now().Add(5 * time.Second); sess.Stats().Background() != 0; {
		if time.Now().After(deadline) {
			t.Fatal("the background work was not finished")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// the key is free again once its work is over
	if !BackgroundGo(sess, "a.example.com", time.Minute, func(context.Context) {}) {
		t.Error("work under a key whose work is over was not started")
	}
	for deadline := time.Now().Add(5 * time.Second); sess.Stats().Background() != 0; {
		if time.Now().After(deadline) {
			t.Fatal("the last work was not finished")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// with no hold, a run with nothing left but background work is held
	none := time.Duration(0)
	sess.Config().BackgroundHold = &none
	if !BackgroundHeld(sess) {
		t.Error("not held with no hold and no other work")
	}
}

// Sessions sharing a lane take turns: a job queued by another session runs
// before the second job of the session the lane just served.
func TestBackgroundLaneTakesTurns(t *testing.T) {
	hold := 20 * time.Minute
	a, b := plugintest.NewSession(t), plugintest.NewSession(t)
	a.Config().BackgroundHold = &hold
	b.Config().BackgroundHold = &hold

	var mu sync.Mutex
	var order []string
	started, release := make(chan struct{}), make(chan struct{})
	job := func(name string) func(context.Context) {
		return func(context.Context) {
			mu.Lock()
			order = append(order, name)
			mu.Unlock()
			if name == "a1" {
				close(started)
				<-release
			}
		}
	}

	l := NewBackgroundLane("test", time.Minute)
	l.Enqueue(a, "a1", "Test", "a1", job("a1"))
	<-started
	l.Enqueue(a, "a2", "Test", "a2", job("a2"))
	l.Enqueue(b, "b1", "Test", "b1", job("b1"))
	close(release)

	for deadline := time.Now().Add(5 * time.Second); a.Stats().Background()+b.Stats().Background() != 0; {
		if time.Now().After(deadline) {
			t.Fatal("the lane did not finish its jobs")
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"a1", "b1", "a2"}; !slices.Equal(order, want) {
		t.Errorf("order %v, want %v", order, want)
	}
}
