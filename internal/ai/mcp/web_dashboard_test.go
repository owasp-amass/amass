// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/internal/collect"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v6/internal/lens"
	"github.com/owasp-amass/amass/v6/internal/review"
)

// storedGraph holds names first stored at the times it lists.
type storedGraph struct {
	graph.Graph
	at []time.Time
}

func (g storedGraph) NamesUnder(_ context.Context, _ string, since time.Time, _ int) (graph.NamesUnder, error) {
	out := graph.NamesUnder{Total: int64(len(g.at))}
	for _, t := range g.at {
		if !t.Before(since) {
			out.New++
		}
	}
	return out, nil
}

// enumerate starts an enumeration of a target and stops it.
func (f *webFixture) enumerate(link, target string) {
	f.t.Helper()
	_, ans, _ := f.tool(link, ToolPlanEnumeration, map[string]any{"target": target}, "")
	var planned struct{ Plan struct{ ID string } }
	_ = json.Unmarshal(ans.Result, &planned)
	args := map[string]any{"target": target, "plan_id": planned.Plan.ID}
	_, ans, _ = f.tool(link, ToolStartEnumeration, args, "")
	if code, _, body := f.tool(link, ToolStartEnumeration, args, ans.Confirm); code != http.StatusOK {
		f.t.Fatalf("start: %s", body)
	}
	run := f.op.Collect.Runs()[0]
	if code, _, body := f.tool(link, ToolStopEnumeration, map[string]any{"run_id": run.ID}, ""); code != http.StatusOK {
		f.t.Fatalf("stop: %s", body)
	}
}

// Each enumeration of a target is given with the names first stored between
// its start and the next one's, the first apart from the rest.
func TestWebNamesByRun(t *testing.T) {
	f := newWebFixture(t)
	// a coarse clock would start two enumerations at the same time
	var minutes atomic.Int64
	began := time.Now()
	f.op.Collect.Now = func() time.Time { return began.Add(time.Duration(minutes.Add(1)) * time.Minute) }
	link := f.link(true)
	get := func() (out webNamesByRun) {
		if code := f.get(link+"/api/names_by_run?target=acme.example", &out); code != http.StatusOK {
			t.Fatalf("names_by_run = %d", code)
		}
		return out
	}
	f.links.Runner.Graph = storedGraph{Graph: f.links.Runner.Graph}
	f.enumerate(link, "acme.example")
	if out := get(); out.First != nil || len(out.Runs) != 0 {
		t.Errorf("one enumeration alone is compared: %+v", out)
	}

	f.enumerate(link, "acme.example")
	f.enumerate(link, "example.org")
	f.enumerate(link, "acme.example")
	runs := f.op.Collect.Runs()
	third, second, first := runs[0].StartedAt, runs[2].StartedAt, runs[3].StartedAt
	f.links.Runner.Graph = storedGraph{Graph: f.links.Runner.Graph,
		at: []time.Time{first.Add(-time.Hour), first, first, first, second, second, third}}
	out := get()
	if out.First == nil || out.First.New != 3 || len(out.Runs) != 2 || out.Runs[0].New != 2 || out.Runs[1].New != 1 ||
		out.Runs[1].RunID != runs[0].ID {
		t.Errorf("names by run = %+v", out)
	}

	var refused map[string]string
	if code := f.get(f.link(false)+"/api/names_by_run?target=acme.example", &refused); code == http.StatusOK {
		t.Error("a read-only link was told of the enumerations")
	}
}

// The operator's coverage report counts the domains no enumeration was
// started for: neither named by one nor taken into a scope.
func TestWebCoverageKnowsTheEnumerations(t *testing.T) {
	f := newWebFixture(t)
	f.links.Runner.Graph = namedGraph{graphtest.ServicesFixture()}
	missing := func(operator bool) any {
		t.Helper()
		var ans struct{ lens.ReportView }
		if code := f.get(f.link(operator)+"/api/report?name=coverage&subject=owasp.org", &ans); code != http.StatusOK {
			t.Fatalf("report = %d", code)
		}
		gaps := ans.Tables[0]
		row := slices.IndexFunc(gaps.Rows, func(r lens.ReportRow) bool { return r.Key == "domains_not_enumerated" })
		if row < 0 {
			return nil
		}
		at := slices.IndexFunc(gaps.Columns, func(c lens.ReportColumn) bool { return c.Path == "missing" })
		return gaps.Rows[row].Cells[at]
	}
	if n := missing(false); n != nil {
		t.Errorf("a read-only link was told that %v were not enumerated", n)
	}
	before, _ := missing(true).(float64)
	if before == 0 {
		t.Fatal("no domain is said not to be enumerated")
	}

	if err := f.op.Journal.RecordScopeExpansion(review.ScopeExpansion{ID: "hdom-1", OrgID: "a", Org: "acme",
		Asset: "owasp.org", Confidence: 70, Signals: []string{"same registrant"}, Status: review.ProposalApplied,
		Reviewer: "jeff"}); err != nil {
		t.Fatal(err)
	}
	if n := missing(true); n != before-1 {
		t.Errorf("a domain taken into a scope: %v are not enumerated, %v were", n, before)
	}
}

// An enumeration started elsewhere, such as with amass enum, is on the
// Dashboard as it runs, and its target stays there afterwards.
func TestWebDashboardShowsEnumerationsStartedElsewhere(t *testing.T) {
	f := newWebFixture(t)
	run := collect.Run{ID: "cli", State: collect.StateRunning, StartedAt: time.Now(), Completed: 3, Total: 9,
		Plan: collect.Plan{Mode: collect.Passive, ScopeType: "domain", ScopeValue: "acme.example"}}
	f.op.Collect.JobRuns = func() []collect.Run { return []collect.Run{run} }

	link := f.link(true)
	get := func() (out webDashboard) {
		t.Helper()
		if code := f.get(link+"/api/dashboard", &out); code != http.StatusOK {
			t.Fatalf("dashboard = %d", code)
		}
		return out
	}
	out := get()
	if len(out.Running) != 1 || !out.Running[0].Elsewhere || *out.Running[0].Total != 9 {
		t.Errorf("running = %+v", out.Running)
	}
	if len(out.Targets) != 1 || out.Targets[0].Target != "acme.example" || out.Targets[0].Last.RunID != "cli" {
		t.Errorf("targets = %+v", out.Targets)
	}

	run.State, run.EndedAt = collect.StateFinished, time.Now()
	if out = get(); len(out.Running) != 0 || len(out.Targets) != 1 {
		t.Errorf("once it finished: running %+v, targets %+v", out.Running, out.Targets)
	}

	// it ended before its job recorded how much work it did
	run.Completed, run.Total = 0, 0
	if out = get(); out.Targets[0].Last.Total != nil || out.Targets[0].Last.Completed != nil {
		t.Errorf("counts that are not known are shown: %+v", out.Targets[0].Last)
	}

	var reader webDashboard
	if f.get(f.link(false)+"/api/dashboard", &reader); len(reader.Running) != 0 || len(reader.Targets) != 0 {
		t.Errorf("a read-only link was told of %+v", reader)
	}
}
