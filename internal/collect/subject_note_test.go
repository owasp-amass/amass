// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"strings"
	"testing"
	"time"
)

// An answer about a subject says when an enumeration of it is running, or
// when its latest one ended early; an older early end is over once a later
// run finished.
func TestSubjectNote(t *testing.T) {
	run := func(id, scope, state string) Run {
		return Run{ID: id, State: state, Plan: Plan{ScopeType: "domain", ScopeValue: scope}, Completed: 4, Total: 9}
	}
	runs := []Run{run("r3", "example.com", StateRunning), run("r2", "owasp.org", StateFinished),
		run("r1", "owasp.org", StateLost), run("r0", "utica.edu", StateLost),
		run("rn", "198.51.100.0/24", StateLost)}
	for subject, want := range map[string]string{"www.example.com": "still running (4 of 9", "owasp.org": "",
		"utica.edu": "was lost", "198.51.100.9": "was lost", "203.0.113.9": "", "sunyit.edu": "", "": ""} {
		got := SubjectNote(runs, subject)
		if (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("note on %q = %q, want %q", subject, got, want)
		}
	}
}

// A run waiting on what works beside it is not said to be stuck.
func TestStalledSaysWhy(t *testing.T) {
	now := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	r := Run{State: StateRunning, Completed: 9, Total: 9, LastProgressAt: now.Add(-StallAfter)}
	if s := r.Stalled(now); !strings.Contains(s, "engine work has been done") {
		t.Errorf("stalled = %q", s)
	}
	r.State = StateFinished
	if s := r.Stalled(now); s != "" {
		t.Errorf("a finished run is stalled: %q", s)
	}
}
