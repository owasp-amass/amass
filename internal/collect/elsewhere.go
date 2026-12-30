// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package collect

import "slices"

// AllRuns lists the enumerations of the database the most recently started
// first: the manager's (Runs), and those started elsewhere, such as with
// amass enum. The latter are to be read: the manager does not supervise,
// stop or resume them, or give them leads.
func (m *Manager) AllRuns() []Run {
	out := m.Runs()
	if m.JobRuns == nil {
		return out
	}

	// a run is recorded as a job too: its own, or the one it joined
	mine := map[string]bool{}
	for _, r := range out {
		mine[r.ID], mine[r.Job] = true, true
	}
	for _, r := range m.JobRuns() {
		if !mine[r.ID] {
			r.Elsewhere = true
			out = append(out, r)
		}
	}
	slices.SortStableFunc(out, func(a, b Run) int { return b.StartedAt.Compare(a.StartedAt) })
	return out
}

// elsewhere returns a run started elsewhere by its ID.
func (m *Manager) elsewhere(id string) (Run, bool) {
	runs := m.AllRuns()
	i := slices.IndexFunc(runs, func(r Run) bool { return r.Elsewhere && r.ID == id })
	if i < 0 {
		return Run{}, false
	}
	return runs[i], true
}
