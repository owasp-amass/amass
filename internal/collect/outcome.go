// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"cmp"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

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

// StallAfter is how long a running run goes without finishing or gaining a
// work item before it is said to be stalled.
const StallAfter = 10 * time.Minute

// Stalled says that a running run has made no progress for StallAfter, and
// for how long, or "" for a run that is moving or has ended.
func (r Run) Stalled(now time.Time) string {
	idle := now.Sub(r.LastProgressAt)
	if r.Finished() || r.LastProgressAt.IsZero() || idle < StallAfter {
		return ""
	}
	if r.Total > 0 && r.Completed >= r.Total {
		return fmt.Sprintf("Its engine work has been done for %s; it stays open for what works beside it, such as "+
			"the document model.", idle.Round(time.Minute))
	}
	return fmt.Sprintf("No work item was finished or added for %s: it may be waiting on a slow source, and it "+
		"ends as timed out when nothing moves for long enough.", idle.Round(time.Minute))
}

// Covers reports whether the run's scope holds a name: its target or one of
// the others beside it, a name below such a domain, or an address in such a
// range.
func (r Run) Covers(name string) bool {
	name = scopeName(name)
	if name == "" {
		return false
	}
	addr, addrErr := netip.ParseAddr(name)
	scope := []ScopeEntry{{Type: r.Plan.ScopeType, Value: r.Plan.ScopeValue}, {Value: r.Plan.Target.Value}}
	for _, e := range append(scope, r.Plan.Also...) {
		v := scopeName(e.Value)
		if v != "" && (name == v || strings.HasSuffix(name, "."+v)) {
			return true
		}
		if p, err := netip.ParsePrefix(v); err == nil && addrErr == nil && p.Contains(addr) {
			return true
		}
	}
	return false
}

// scopeName is a scope value as names are compared.
func scopeName(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

// SubjectNote says what the runs leave unfinished about a subject: that an
// enumeration of it is running, or that its latest one ended early. runs are
// the most recently started first, as Runs lists them; "" says neither.
func SubjectNote(runs []Run, subject string) string {
	for _, r := range runs {
		if !r.Covers(subject) {
			continue
		}
		if !r.Finished() {
			return fmt.Sprintf("Enumeration %s of this subject is still running (%d of %d work items done), so "+
				"this answer may miss what it has yet to find.", r.ID, r.Completed, r.Total)
		}
		return r.Outcome()
	}
	return ""
}

// runGrace is how long after a run ends what it raised is still being
// recorded, such as the merges applied at its end.
const runGrace = 10 * time.Minute

// RunsAt are the runs under way at a time, or, when none was, those that had
// ended shortly before it.
func RunsAt(runs []Run, at time.Time) []Run {
	var during, after []Run
	for _, r := range runs {
		switch {
		case at.Before(r.StartedAt):
		case !r.Finished() || !at.After(r.EndedAt):
			during = append(during, r)
		case at.Sub(r.EndedAt) <= runGrace:
			after = append(after, r)
		}
	}
	if len(during) > 0 {
		return during
	}
	return after
}

// Target names what the run enumerates.
func (r Run) Target() string { return cmp.Or(r.Plan.ScopeValue, r.Plan.Target.Value) }
