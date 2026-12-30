// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"sync"
	"time"

	"github.com/owasp-amass/amass/v6/internal/collect"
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

// runRow is a run as enumeration_status lists it; run_id gives its whole
// plan and result.
type runRow struct {
	RunID     string    `json:"run_id"`
	Target    string    `json:"target"`
	Also      []string  `json:"also,omitempty"`
	Mode      string    `json:"mode"`
	Expand    bool      `json:"expand,omitempty"`
	State     string    `json:"state"`
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at,omitzero"`
	// Completed and Total are left out when they are not known.
	Completed *int `json:"work_items_completed,omitempty"`
	Total     *int `json:"work_items_total,omitempty"`
	// Elsewhere is set for a run this server did not start.
	Elsewhere bool `json:"elsewhere,omitempty"`
	// EndedEarly is the run's Outcome when it ended before its work was
	// done, and Stalled says a running one makes no progress.
	EndedEarly string `json:"ended_early,omitempty"`
	Stalled    string `json:"stalled,omitempty"`
	// Unanswered names the data sources that gave no answer.
	Unanswered []string `json:"unanswered_sources,omitempty"`
}

// runRows lists runs in their order, only those covering target when it is
// given.
func runRows(runs []collect.Run, target string, now time.Time) []runRow {
	rows := []runRow{}
	for _, r := range runs {
		if target != "" && !r.Covers(target) {
			continue
		}
		row := runRow{RunID: r.ID, Target: r.Target(), Mode: string(r.Plan.Mode), Expand: r.Plan.Expand,
			State: r.State, StartedAt: r.StartedAt, EndedAt: r.EndedAt,
			Elsewhere:  r.Elsewhere,
			EndedEarly: r.Outcome(), Stalled: r.Stalled(now), Unanswered: r.Unanswered}
		row.Completed, row.Total = itemCounts(r)
		for _, e := range r.Plan.Also {
			row.Also = append(row.Also, e.Value)
		}
		rows = append(rows, row)
	}
	return rows
}

// itemCounts returns a run's counts of its work, or nil when they are not
// known: a run started elsewhere that ended before its job recorded them.
func itemCounts(r collect.Run) (completed, total *int) {
	if r.Elsewhere && r.State != collect.StateRunning && r.Total == 0 {
		return nil, nil
	}
	return &r.Completed, &r.Total
}
