// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/engine/plugins/plugintest"
)

// A panic in work that defers Guard is stopped and logged with what the
// work was, and whoever waits for the work gets its answer.
func TestGuardStopsAPanic(t *testing.T) {
	var logged bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	defer slog.SetDefault(old)

	answer := make(chan string, 1)
	go func() {
		defer Guard(nil, "reading an answer", func() { answer <- "none" })
		var record []byte
		_ = record[4]
		answer <- "read"
	}()

	select {
	case got := <-answer:
		if got != "none" {
			t.Errorf("the waiter was answered %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the waiter was never answered")
	}
	if out := logged.String(); !strings.Contains(out, "work outside a handler panicked") || !strings.Contains(out, "reading an answer") ||
		!strings.Contains(out, "index out of range") || !strings.Contains(out, "guard_test.go") {
		t.Errorf("the panic was logged as: %s", out)
	}

	// work that does not panic is left alone
	done := make(chan bool, 1)
	func() {
		defer Guard(nil, "nothing", func() { done <- true })
	}()
	if len(done) != 0 {
		t.Error("work that ended well was treated as a panic")
	}
}

// Background work that panics does not stop the engine: its session's
// counts are settled, and the lane and the session go on to other work.
func TestBackgroundWorkSurvivesAPanic(t *testing.T) {
	sess := plugintest.NewSession(t)
	lane := NewBackgroundLane("test lane", time.Second)

	ran := make(chan string, 2)
	lane.Enqueue(sess, "first", "Test", "a job that panics", func(context.Context) {
		panic("the job read something it could not")
	})
	lane.Enqueue(sess, "second", "Test", "the job after it", func(context.Context) { ran <- "second" })
	select {
	case <-ran:
	case <-time.After(5 * time.Second):
		t.Fatal("the lane stopped at the job that panicked")
	}

	if !BackgroundGo(sess, "beside", time.Second, func(context.Context) { panic("beside the lanes") }) {
		t.Fatal("the work was not started")
	}
	deadline := time.Now().Add(5 * time.Second)
	for sess.Stats().Background() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := sess.Stats().Background(); n != 0 {
		t.Errorf("%d pieces of background work are still counted", n)
	}
	if !BackgroundGo(sess, "beside", time.Second, func(context.Context) { ran <- "again" }) {
		t.Error("the work that panicked is still said to be going")
	}
	select {
	case <-ran:
	case <-time.After(5 * time.Second):
		t.Fatal("work beside the lanes did not run after a panic")
	}
}
