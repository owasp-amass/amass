// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"sync"

	"github.com/owasp-amass/amass/v5/internal/collect"
)

// runEnd is how a run ended, as wait_for_proposals reports it.
type runEnd struct {
	RunID string `json:"run_id"`
	State string `json:"state"`
	// EndedEarly is the run's Outcome when it ended before its work was
	// done, for the user to hear first.
	EndedEarly string `json:"ended_early,omitempty"`
}

// runEnds keeps which ended runs wait_for_proposals has reported, so each
// end is said once and at once. Watchers sharing a server share it: one
// reports an end, as one reports a proposal.
type runEnds struct {
	mu   sync.Mutex
	told map[string]bool
}

// check returns the ended runs not yet reported and marks them reported.
// With start set (a watch beginning) it only marks them: what ended before
// the watch is enumeration_status's to tell.
func (e *runEnds) check(runs []collect.Run, start bool) []runEnd {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.told == nil {
		e.told = map[string]bool{}
	}

	var out []runEnd
	for _, r := range runs {
		if !r.Finished() || e.told[r.ID] {
			continue
		}
		e.told[r.ID] = true
		if !start {
			out = append(out, runEnd{RunID: r.ID, State: r.State, EndedEarly: r.Outcome()})
		}
	}
	return out
}

// endedRuns is check over the operator's runs, nil without an engine.
func (op *Operator) endedRuns() func(start bool) []runEnd {
	if op.Collect == nil {
		return nil
	}
	return func(start bool) []runEnd { return op.ends.check(op.Collect.Runs(), start) }
}

// earlyEnds are the runs among runs that ended early, each with its
// outcome, for enumeration_status's list.
func earlyEnds(runs []collect.Run) []runEnd {
	var out []runEnd
	for _, r := range runs {
		if o := r.Outcome(); o != "" {
			out = append(out, runEnd{RunID: r.ID, State: r.State, EndedEarly: o})
		}
	}
	return out
}
