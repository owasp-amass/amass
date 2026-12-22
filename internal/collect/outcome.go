// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package collect

import "fmt"

// EndedEarly reports whether the run ended before its work was done for a
// reason nobody chose: the engine lost its session or stopped answering,
// or the run timed out. A run stopped on request did not end early.
func (r Run) EndedEarly() bool {
	switch r.State {
	case StateLost, StateFailed, StateTimedOut:
		return true
	}
	return false
}

// endedWhy words each early end.
var endedWhy = map[string]string{StateLost: "was lost", StateFailed: "failed", StateTimedOut: "timed out"}

// Outcome says how an early end left the run, to be told to the user before
// what it found: why it ended, how much of its work was not done, and that
// what it found before then is stored. It is empty for a run that is going
// or ended as asked.
func (r Run) Outcome() string {
	if !r.EndedEarly() {
		return ""
	}

	s := "The enumeration " + endedWhy[r.State]
	if r.Error != "" {
		s += " (" + r.Error + ")"
	}
	if r.Total > 0 {
		s += fmt.Sprintf(" with %d of its %d work items not done", max(r.Total-r.Completed, 0), r.Total)
	}
	return s + ". What it found before then is stored and can be used, but answers about its scope may " +
		"lack what the rest would have found; enumerating the scope again, with the user's approval, " +
		"finishes it."
}
