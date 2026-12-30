// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/owasp-amass/amass/v6/engine/sessions/scope"
	"github.com/owasp-amass/amass/v6/internal/coord"
	"github.com/owasp-amass/asset-db/repository"
	dbt "github.com/owasp-amass/asset-db/types"
)

// setupJob makes the session a worker of a job, when the database keeps the
// journal, leases and work queues the workers share: of the running job
// named want, or, without one, of the running job of its scope, whose
// configuration it then takes; otherwise of a new job, its own. A job named
// want that is not running is an error.
func (s *Session) setupJob(want string) error {
	s.job = s.id.String()
	topic, leases := coord.Open(s.db, WorkTopic), coord.OpenLeases(s.db)
	if _, ok := s.db.(repository.WorkQueue); !ok || topic == nil || leases == nil {
		if want != "" {
			return errors.New("the database keeps no jobs to join")
		}
		return nil
	}
	if addr, ok := claimEgress(leases); !ok {
		return errSecondEngine(addr)
	}
	s.work, s.leases = topic, leases
	if want == "" && !s.cfg.JoinsRunningJobs() {
		return nil
	}

	j := s.findJob(want, scopeFingerprint(s.cfg))
	if j == nil {
		if want != "" {
			return fmt.Errorf("job %s is not running", want)
		}
		return nil
	}
	cfg, err := mergeJobConfig(s.cfg, j.Record)
	if err != nil {
		if want != "" {
			return fmt.Errorf("the configuration of job %s: %w", want, err)
		}
		s.log.Warn("the running job's configuration was not read; starting a new job", "job", j.ID,
			slog.String("error", err.Error()))
		return nil
	}

	s.cfg, s.job, s.run, s.joined = cfg, j.ID, j.Record.Run, true
	s.scope = scope.CreateFromConfigScope(s)
	s.log.Info("joined the running enumeration of this scope; the job's configuration is used", "job", j.ID)
	return nil
}

// findJob returns the running job named want, or, without want, the
// running job whose scope has the fingerprint. A job whose workers are all
// gone is ended on the way, and its queue deleted.
func (s *Session) findJob(want, fingerprint string) *job {
	if want == "" && fingerprint == "" {
		return nil
	}
	recs, err := s.work.ReadWhere(dbt.JournalFilter{Kinds: jobKinds}, 0)
	if err != nil {
		return nil
	}
	jobs := map[string]*job{}
	foldJobs(jobs, recs)

	var found *job
	for _, j := range jobs {
		if j.Ended || j.Record.Config == nil {
			continue
		}
		if !s.jobLive(j, "") {
			q, _ := s.db.(repository.WorkQueue)
			if endAbandoned(j, s.work, s.leases, s.runs, q, s.id.String()) {
				s.engineLog().Info("ended a job whose workers all stopped", "job", j.ID)
			}
			continue
		}
		if (want != "" && j.ID == want) || (want == "" && j.Record.Fingerprint == fingerprint) {
			found = j
		}
	}
	return found
}

// jobLive reports whether a worker of the job other than except still holds
// its lease.
func (s *Session) jobLive(j *job, except string) bool {
	for _, w := range j.Workers {
		if w == except {
			continue
		}
		if _, ok := s.leases.Find(workerLease(j.ID, w)); ok {
			return true
		}
	}
	return false
}

// endAbandoned ends a job whose workers all stopped without ending it, and
// reports whether it did: its run is stopped and its queue deleted. by names
// who ended it.
func endAbandoned(j *job, work *coord.Topic, leases *coord.Leases, runs repository.RunRecorder,
	q repository.WorkQueue, by string) bool {
	if !leases.Try(jobEndLease(j.ID), jobEndLeaseTTL) {
		return false
	}
	done, items := workCounts(q, j.ID)
	_, _ = work.Append(JobStoppedKind, j.ID, workerRecord{Worker: by,
		Reason: reasonAbandoned, Done: done, Items: items})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if runs != nil && j.Record.Run != "" {
		_, _ = runs.FinishRun(ctx, j.Record.Run, dbt.RunStopped, time.Time{})
	}
	if q != nil {
		_ = q.DeleteQueue(ctx, j.ID)
	}
	return true
}

// startJob records a new job, unless the session joined one, and the
// session as one of its workers, holding its worker lease while it runs.
func (s *Session) startJob() {
	if s.work == nil {
		return
	}

	worker := s.id.String()
	s.inJob = true
	s.renewWorker()
	// the worker is recorded before the job, so no engine reading in between
	// takes the new job for one whose workers are gone
	_, _ = s.work.Append(JobWorkerKind, s.job, workerRecord{Worker: worker})
	s.addWorker(worker)
	if !s.joined {
		raw, err := jobConfig(s.cfg)
		if err == nil {
			_, err = s.work.Append(JobKind, s.job, jobRecord{Fingerprint: scopeFingerprint(s.cfg), Run: s.run,
				Config: raw})
		}
		if err != nil {
			s.log.Warn("the job was not recorded; other engines cannot join it", slog.String("error", err.Error()))
		}
	}

	s.renewing.Add(1)
	// unguarded: the engine cannot run without this loop; a panic in it
	// stops the engine, where it is seen and the engine is started again
	go func() {
		defer s.renewing.Done()
		t := time.NewTicker(workerRenewEvery)
		defer t.Stop()
		for {
			select {
			case <-s.done:
				return
			case <-t.C:
				s.renewWorker()
			}
		}
	}()
}
