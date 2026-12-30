// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/collect"
	"github.com/owasp-amass/amass/v5/internal/coord"
	"github.com/owasp-amass/asset-db/repository"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// countsTimeout bounds the count of one running job's work.
const countsTimeout = 5 * time.Second

// jobRuns reads the jobs recorded in a database as enumeration runs. Every
// session on a database that keeps jobs records one, whoever started it, so
// these are all of its enumerations: those of amass enum too, which no run
// manager started.
type jobRuns struct {
	work   *coord.Topic
	leases *coord.Leases
	queue  repository.WorkQueue

	mu sync.Mutex
	// jobs are the jobs read so far, without their configurations, runs
	// what each says of its enumeration, and seq how far the topic was read.
	jobs map[string]*job
	runs map[string]collect.Run
	seq  int64
}

// JobRuns returns a function that lists the enumerations recorded in the
// database, in no order, or nil for a database that keeps no jobs.
func JobRuns(db repository.Repository) func() []collect.Run {
	if db == nil {
		return nil
	}
	queue, ok := db.(repository.WorkQueue)
	topic, leases := coord.Open(db, WorkTopic), coord.OpenLeases(db)
	if !ok || topic == nil || leases == nil {
		return nil
	}
	r := &jobRuns{work: topic, leases: leases, queue: queue, jobs: map[string]*job{}, runs: map[string]collect.Run{}}
	return r.list
}

func (r *jobRuns) list() []collect.Run {
	r.mu.Lock()
	defer r.mu.Unlock()

	if recs, err := r.work.ReadWhere(dbt.JournalFilter{Kinds: jobKinds}, r.seq); err == nil {
		foldJobs(r.jobs, recs)
		for _, rec := range recs {
			r.read(rec)
		}
	}
	out := make([]collect.Run, 0, len(r.runs))
	for id, run := range r.runs {
		if run.State == collect.StateRunning {
			r.progress(r.jobs[id], &run)
		}
		out = append(out, run)
	}
	return out
}

// read takes what a job record says of its enumeration.
func (r *jobRuns) read(rec *dbt.JournalRecord) {
	r.seq = max(r.seq, rec.Seq)
	switch rec.Kind {
	case JobKind:
		j := r.jobs[rec.Key]
		cfg := &config.Config{}
		if j == nil || json.Unmarshal(j.Record.Config, cfg) != nil {
			return
		}
		j.Record.Config = nil
		run := collect.Run{ID: rec.Key, Job: rec.Key, Plan: jobPlan(cfg), State: collect.StateRunning, StartedAt: rec.At}
		if run.Target() != "" {
			r.runs[rec.Key] = run
		}
	case JobFinishedKind, JobStoppedKind:
		run, ok := r.runs[rec.Key]
		if !ok {
			return
		}
		var wr workerRecord
		_ = json.Unmarshal(rec.Data, &wr)
		run.EndedAt, run.State = rec.At, collect.StateFinished
		switch {
		case rec.Kind == JobStoppedKind && wr.Reason == reasonAbandoned:
			run.State, run.Error = collect.StateLost, wr.Reason
		case rec.Kind == JobStoppedKind:
			run.State = collect.StateStopped
		}
		r.runs[rec.Key] = run
	}
}

// progress fills in how far a running job is, or that it is lost when none
// of its workers holds its lease any more.
func (r *jobRuns) progress(j *job, run *collect.Run) {
	live := time.Since(run.StartedAt) < workerLeaseTTL
	for _, w := range j.Workers {
		if live {
			break
		}
		_, live = r.leases.Find(workerLease(j.ID, w))
	}
	if !live {
		run.State, run.Error = collect.StateLost, reasonAbandoned
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), countsTimeout)
	defer cancel()
	if counts, err := r.queue.CountWorkByKind(ctx, j.ID); err == nil {
		c := counts.Total()
		run.Completed, run.Total = int(c.Done), int(c.Done+c.Queued+c.Leased)
	}
}

// jobPlan is what a job's configuration says it enumerates: its scope, or
// what it starts from when its scope is yet to be found.
func jobPlan(cfg *config.Config) collect.Plan {
	plan := collect.Plan{Status: collect.StatusApproved, Mode: collect.Passive}
	if cfg.Active {
		plan.Mode = collect.Active
	}
	entries := scopeEntries(cfg.Scope)
	if len(entries) == 0 {
		entries = scopeEntries(cfg.Seed)
	}
	if len(entries) > 0 {
		plan.ScopeType, plan.ScopeValue, plan.Also = entries[0].Type, entries[0].Value, entries[1:]
	}
	return plan
}

// entryTypes names each type of a run's scope as a plan does.
var entryTypes = map[oam.AssetType]string{oam.FQDN: "domain", oam.IPAddress: "ip", oam.Netblock: "cidr",
	oam.AutonomousSystem: "asn"}

// scopeEntries lists what a scope names to be enumerated. Its organizations,
// phone numbers and street addresses count only when it names nothing else:
// beside a domain, they say whose assets may join it.
func scopeEntries(sc *config.Scope) []collect.ScopeEntry {
	var out []collect.ScopeEntry
	for _, t := range runScope(sc) {
		out = append(out, collect.ScopeEntry{Type: entryTypes[t.Type], Value: t.Key})
	}
	if sc == nil || len(out) > 0 {
		return out
	}
	add := func(kind string, values []string) {
		for _, v := range values {
			if v = strings.TrimSpace(v); v != "" {
				out = append(out, collect.ScopeEntry{Type: kind, Value: v})
			}
		}
	}
	add("organization", sc.Organizations)
	add("phone", sc.Phones)
	add("street_address", sc.StreetAddresses)
	return out
}
