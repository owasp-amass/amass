// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

import "testing"

// startedElsewhere makes the enumerations of withRuns ones that were not
// started here, such as with amass enum.
func startedElsewhere(w *world, state string, total int) {
	as := w.answers["tool"].(answerFunc)
	w.answers["tool"] = answerFunc(func(c *call, w *world) any {
		out := as(c, w)
		if answer, ok := out.(obj); ok {
			if result, ok := answer["result"].(obj); ok {
				if run, ok := result["run"].(obj); ok {
					run["elsewhere"], run["state"], run["work_items_total"] = true, state, total
					delete(run, "approved_by")
					delete(run, "unanswered_sources")
				}
			}
		}
		return out
	})
}

// An enumeration started elsewhere can be watched, and is not offered to be
// stopped here.
func TestAppRunStartedElsewhere(t *testing.T) {
	w := newWorld()
	withRuns(w)
	startedElsewhere(w, "running", 900)
	p := openApp(t, w, "runs/"+theRun)
	p.loc("#elsewhere").expectContains("Stop it where it was started.")
	p.loc("#stop").expectCount(0)
	p.loc("#toGraph").expectVisible()
	p.loc(".figures").expectContains("of 900 items")
	p.loc("#run").expectNotContains("Every source asked")
	p.noProblems()
}

// The work of one that ended is no longer counted, so no count is shown.
func TestAppRunStartedElsewhereEnded(t *testing.T) {
	w := newWorld()
	withRuns(w)
	startedElsewhere(w, "stopped", 0)
	p := openApp(t, w, "runs/"+theRun)
	p.loc("#elsewhere").expectContains("such as with amass enum")
	p.loc("#elsewhere").expectNotContains("Stop it")
	p.loc(".figures").expectNotContains("items")
	p.noProblems()
}
