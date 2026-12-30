// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/collect"
	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
)

// Every session on a database is listed as an enumeration, whoever started
// it: what it enumerates, how far it is while it runs, and how it ended.
func TestJobRunsListsEverySession(t *testing.T) {
	repo, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "assets.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()

	list := JobRuns(repo)
	if list == nil {
		t.Fatal("the database keeps jobs, yet lists none")
	}
	if runs := list(); len(runs) != 0 {
		t.Fatalf("a new database lists %+v", runs)
	}
	get := func(id string) collect.Run {
		t.Helper()
		for _, r := range list() {
			if r.ID == id {
				return r
			}
		}
		t.Fatalf("enumeration %s is not listed", id)
		return collect.Run{}
	}

	cfg := jobConfigFor("Example.com", "k1")
	cfg.Active = true
	cfg.Scope.ASNs = []int{64496}
	s := jobSession(t, repo, cfg)
	start(t, s, "")
	ctx, q := context.Background(), repo.(repository.WorkQueue)
	for _, id := range []string{"1", "2"} {
		if err := q.EnqueueWork(ctx, s.job, "FQDN", id); err != nil {
			t.Fatal(err)
		}
	}
	r := get(s.job)
	if r.Target() != "example.com" || r.Plan.ScopeType != "domain" || r.Plan.Mode != collect.Active ||
		len(r.Plan.Also) != 1 || r.Plan.Also[0] != (collect.ScopeEntry{Type: "asn", Value: "64496"}) {
		t.Errorf("the enumeration's plan is %+v", r.Plan)
	}
	if r.State != collect.StateRunning || r.Total != 2 || r.Completed != 0 || time.Since(r.StartedAt) > time.Minute {
		t.Errorf("the running enumeration is %+v", r)
	}

	// a second session of the scope works on the same job, not on another
	second := jobSession(t, repo, jobConfigFor("example.com", "k2"))
	second.cfg.Scope.ASNs = []int{64496}
	start(t, second, "")
	if runs := list(); !second.joined || len(runs) != 1 {
		t.Errorf("with a joined session, %d enumerations are listed (joined %v)", len(runs), second.joined)
	}

	// the counts outlive the queue, which is deleted when the job ends
	if won, err := q.ClaimWork(ctx, s.job, "FQDN", "w", 1, time.Minute); err != nil || len(won) != 1 {
		t.Fatalf("claimed %v, %v", won, err)
	} else if err := q.AckWork(ctx, s.job, won[0], "w"); err != nil {
		t.Fatal(err)
	}
	leave(second)
	leave(s)
	if err := q.DeleteQueue(ctx, s.job); err != nil {
		t.Fatal(err)
	}
	if r = get(s.job); r.State != collect.StateStopped || r.EndedAt.IsZero() || r.Completed != 1 || r.Total != 2 {
		t.Errorf("an enumeration that left work is %+v", r)
	}
}

// An enumeration whose engine is gone is lost, before and after another
// session ends its job.
func TestJobRunsSaysWhatIsLost(t *testing.T) {
	repo, err := assetdb.New(sqlite3.SQLite, filepath.Join(t.TempDir(), "assets.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()

	s := jobSession(t, repo, jobConfigFor("crash.example", "k"))
	start(t, s, "")
	s.leases.Release(workerLease(s.job, s.id.String()))

	r := &jobRuns{work: s.work, leases: s.leases, queue: repo.(repository.WorkQueue),
		jobs: map[string]*job{}, runs: map[string]collect.Run{}}
	if runs := r.list(); len(runs) != 1 || runs[0].State != collect.StateRunning {
		t.Fatalf("an enumeration that just started is %+v", runs)
	}
	run := r.runs[s.job]
	run.StartedAt = run.StartedAt.Add(-2 * workerLeaseTTL)
	r.runs[s.job] = run
	if runs := r.list(); runs[0].State != collect.StateLost || runs[0].Outcome() == "" {
		t.Errorf("an enumeration with no engine is %+v", runs[0])
	}

	start(t, jobSession(t, repo, jobConfigFor("other.example", "k")), "")
	for _, got := range r.list() {
		if got.ID == s.job && (got.State != collect.StateLost || got.EndedAt.IsZero()) {
			t.Errorf("the ended job's enumeration is %+v", got)
		}
	}
}

// What an enumeration starts from is listed when its scope names nothing.
func TestJobPlan(t *testing.T) {
	org := &config.Scope{Organizations: []string{" Acme ", ""}}
	for name, c := range map[string]struct {
		cfg    *config.Config
		target string
		also   int
	}{
		"organization": {&config.Config{Scope: org}, "Acme", 0},
		"seed":         {&config.Config{Scope: &config.Scope{}, Seed: &config.Scope{Phones: []string{"+15555550100"}}}, "+15555550100", 0},
		"domains":      {&config.Config{Scope: &config.Scope{Domains: []string{"a.example", "b.example"}, Organizations: org.Organizations}}, "a.example", 1},
		"nothing":      {&config.Config{}, "", 0},
	} {
		plan := jobPlan(c.cfg)
		if plan.ScopeValue != c.target || len(plan.Also) != c.also || plan.Mode != collect.Passive {
			t.Errorf("%s: %+v", name, plan)
		}
	}
	if JobRuns(nil) != nil {
		t.Error("no database lists enumerations")
	}
}
