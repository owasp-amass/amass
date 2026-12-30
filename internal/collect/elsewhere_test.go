// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Enumerations started elsewhere are listed with the manager's, each once,
// and can be read but not stopped here.
func TestAllRunsHoldsThoseStartedElsewhere(t *testing.T) {
	began := time.Now()
	m := &Manager{Engine: newFake()}
	defer m.Close()
	if len(m.AllRuns()) != 0 {
		t.Fatal("a new manager lists enumerations")
	}
	mine := Run{ID: "mine", Job: "shared", State: StateFinished, StartedAt: began.Add(-time.Hour)}
	m.mu.Lock()
	m.runs["mine"] = &mine
	m.mu.Unlock()
	m.JobRuns = func() []Run {
		return []Run{{ID: "mine", State: StateFinished, StartedAt: began.Add(-time.Hour)},
			{ID: "shared", State: StateFinished, StartedAt: began.Add(-2 * time.Hour)},
			{ID: "cli", State: StateRunning, StartedAt: began, Plan: Plan{ScopeType: "domain", ScopeValue: "example.com"}}}
	}

	runs := m.AllRuns()
	if len(runs) != 2 || runs[0].ID != "cli" || !runs[0].Elsewhere || runs[1].ID != "mine" || runs[1].Elsewhere {
		t.Fatalf("the enumerations are %+v", runs)
	}
	if len(m.Runs()) != 1 {
		t.Error("the manager took over an enumeration started elsewhere")
	}
	if r, ok := m.Get("cli"); !ok || r.Target() != "example.com" {
		t.Errorf("the enumeration started elsewhere is %+v, %v", r, ok)
	}
	if _, ok := m.Get("none"); ok {
		t.Error("an enumeration nobody started was found")
	}
	r, err := m.Stop(context.Background(), "cli")
	if err == nil || !strings.Contains(err.Error(), "where it was started") || r.State != StateRunning {
		t.Errorf("stopping it gave %+v, %v", r, err)
	}
}
