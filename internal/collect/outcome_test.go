// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"strings"
	"testing"
)

// A run that ended before its work was done says why, how much was left
// and that what it found is stored; one that finished or was stopped on
// request says nothing.
func TestRunOutcome(t *testing.T) {
	lost := Run{State: StateLost, Error: "the engine no longer has this session", Completed: 98, Total: 100}
	if !lost.EndedEarly() {
		t.Fatal("a lost run did not end early")
	}
	for _, want := range []string{"was lost", "no longer has this session", "2 of its 100 work items not done",
		"is stored", "user's approval"} {
		if !strings.Contains(lost.Outcome(), want) {
			t.Errorf("outcome lacks %q: %s", want, lost.Outcome())
		}
	}
	if o := (Run{State: StateTimedOut}).Outcome(); !strings.Contains(o, "timed out") || strings.Contains(o, "work items") {
		t.Errorf("timed out with no count = %s", o)
	}
	for _, st := range []string{StateRunning, StateFinished, StateStopped} {
		if r := (Run{State: st}); r.EndedEarly() || r.Outcome() != "" {
			t.Errorf("%s: ended early %v, outcome %q", st, r.EndedEarly(), r.Outcome())
		}
	}
}
