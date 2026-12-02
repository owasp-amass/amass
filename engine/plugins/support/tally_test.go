// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// Each session's summary is logged once, when that session ends, and only
// sessions still open are logged when the plugin stops.
func TestTalliesPerSession(t *testing.T) {
	var buf syncBuffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	keys := []string{"answered", "no_answer", "skipped"}
	tallies := NewTallies(len(keys), func() *slog.Logger { return logger }, func(counts []int) (string, []any) {
		return "probes", CountAttrs(keys, counts)
	})

	ended, endedCancel := context.WithCancel(context.Background())
	open, openCancel := context.WithCancel(context.Background())
	defer openCancel()

	a, b := uuid.New(), uuid.New()
	tallies.record(a, ended, 0)
	tallies.record(a, ended, 1)
	tallies.record(a, ended, 1)
	tallies.record(a, ended, 7) // not an outcome
	tallies.record(a, ended, -1)
	tallies.record(b, open, 1)

	endedCancel()
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(buf.String(), a.String()) {
		if time.Now().After(deadline) {
			t.Fatal("the ended session's summary was not logged")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if out := buf.String(); !strings.Contains(out, "msg=probes") || !strings.Contains(out, "answered=1 no_answer=2") ||
		strings.Contains(out, "skipped") {
		t.Fatalf("ended session summary: %s", out)
	}
	if strings.Contains(buf.String(), b.String()) {
		t.Fatal("the open session was logged before it ended")
	}

	tallies.FlushAll()
	tallies.FlushAll()
	out := buf.String()
	if strings.Count(out, a.String()) != 1 || strings.Count(out, b.String()) != 1 {
		t.Fatalf("each session should be logged exactly once:\n%s", out)
	}
}

// A summary with no message is not logged.
func TestTalliesWithoutAMessage(t *testing.T) {
	var buf syncBuffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	tallies := NewTallies(1, func() *slog.Logger { return logger }, func([]int) (string, []any) { return "", nil })

	tallies.record(uuid.New(), context.Background(), 0)
	tallies.FlushAll()
	if out := buf.String(); out != "" {
		t.Errorf("logged %q", out)
	}
}

func TestCountAttrs(t *testing.T) {
	got := CountAttrs([]string{"a", "b", "c"}, []int{2, 0, 5, 9})
	want := []any{"a", 2, "c", 5}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
