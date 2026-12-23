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

// enumeration_status's list says on each run itself whether it ended early
// or is stalled, and lists only the runs covering a target when one is given.
func TestRunRows(t *testing.T) {
	now := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	plan := func(value string) collect.Plan { return collect.Plan{ScopeType: "domain", ScopeValue: value} }
	runs := []collect.Run{
		{ID: "a", Plan: plan("owasp.org"), State: collect.StateRunning, LastProgressAt: now.Add(-20 * time.Minute),
			Completed: 3, Total: 9},
		{ID: "b", Plan: plan("example.com"), State: collect.StateFailed},
		{ID: "c", Plan: plan("example.com"), State: collect.StateStopped},
		{ID: "d", Plan: plan("owasp.org"), State: collect.StateRunning, LastProgressAt: now.Add(-time.Minute)},
	}
	got := runRows(runs, "", now)
	if len(got) != 4 || !strings.Contains(got[1].EndedEarly, "failed") || !strings.Contains(got[0].Stalled, "20m") {
		t.Fatalf("rows = %+v", got)
	}
	for _, i := range []int{0, 2, 3} {
		if got[i].EndedEarly != "" {
			t.Errorf("run %s reads as ended early: %+v", got[i].RunID, got[i])
		}
	}
	if got[1].Stalled != "" || got[3].Stalled != "" {
		t.Errorf("a run that ended or is moving reads as stalled: %+v", got)
	}

	if got = runRows(runs, "WWW.OWASP.org.", now); len(got) != 2 || got[0].RunID != "a" || got[1].RunID != "d" {
		t.Errorf("runs of owasp.org = %+v", got)
	}
	if got = runRows(runs, "notowasp.org", now); got == nil || len(got) != 0 {
		t.Errorf("runs of another domain = %+v, want an empty list", got)
	}
}
