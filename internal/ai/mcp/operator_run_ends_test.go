// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/owasp-amass/amass/v5/internal/collect"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// A watch reports each run that ends after it began, once, and returns at
// once for it; a run lost midway says so, how much was left, and that what
// it found is stored.
func TestWatchSaysARunEndedAtOnce(t *testing.T) {
	defer func(d time.Duration) { decisionPoll = d }(decisionPoll)
	decisionPoll = 10 * time.Millisecond

	journal := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	old := collect.Run{ID: "old", State: collect.StateFinished}
	going := collect.Run{ID: "going", State: collect.StateRunning, Completed: 98, Total: 100}
	runs := []collect.Run{old, going}
	var ends runEnds
	ended := func(start bool) []runEnd { return ends.check(runs, start) }

	answer := func(cursor string, wait time.Duration) watchAnswer {
		t.Helper()
		res, err := watchDecisions(context.Background(), journal, cursor, wait, nil, ended)
		if err != nil {
			t.Fatal(err)
		}
		var got watchAnswer
		if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &got); err != nil {
			t.Fatal(err)
		}
		return got
	}

	// the run that ended before the watch is not reported
	base := answer("", 0)
	if got := answer(base.Cursor, 0); len(got.RunsEnded) != 0 {
		t.Errorf("an end from before the watch was reported: %+v", got.RunsEnded)
	}

	// the engine loses the running one: the next call returns long before
	// its wait is over
	going.State, going.Error = collect.StateLost, "the engine no longer has this session"
	runs = []collect.Run{old, going}
	begun := time.Now()
	got := answer(base.Cursor, time.Minute)
	if time.Since(begun) > 10*time.Second {
		t.Errorf("the end was not said at once (%s)", time.Since(begun))
	}
	if len(got.RunsEnded) != 1 || got.RunsEnded[0].RunID != "going" || got.RunsEnded[0].State != collect.StateLost ||
		!strings.Contains(got.RunsEnded[0].EndedEarly, "2 of its 100 work items not done") {
		t.Fatalf("runs ended = %+v", got.RunsEnded)
	}
	if got.Cursor == "" || got.Items == nil {
		t.Errorf("the review items were dropped: %+v", got)
	}

	// said once
	if again := answer(base.Cursor, 0); len(again.RunsEnded) != 0 {
		t.Errorf("the end was reported twice: %+v", again.RunsEnded)
	}
}

// enumeration_status's list names the runs that ended early, not those
// that finished or were stopped.
func TestEarlyEnds(t *testing.T) {
	got := earlyEnds([]collect.Run{{ID: "a", State: collect.StateFinished}, {ID: "b", State: collect.StateFailed},
		{ID: "c", State: collect.StateStopped}, {ID: "d", State: collect.StateRunning}})
	if len(got) != 1 || got[0].RunID != "b" || !strings.Contains(got[0].EndedEarly, "failed") {
		t.Errorf("ended early = %+v", got)
	}
}
