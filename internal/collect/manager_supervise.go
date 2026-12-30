// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	et "github.com/owasp-amass/amass/v6/engine/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// supervise polls a run until it ends. The caller holds m.mu.
func (m *Manager) supervise(token uuid.UUID, r *Run, release func()) {
	ctx, cancel := context.WithCancel(context.Background())
	m.cancels[r.ID] = cancel
	m.wg.Add(1)
	id := r.ID
	go func() {
		defer et.Guard(nil, "following a collection run")
		defer m.wg.Done()
		defer release()
		defer cancel()
		pending := m.begin(ctx, token, id)
		m.poll(ctx, token, id, pending)
		m.finish(id)
	}()
}

// finish calls the companions that finish runs, once the run has ended.
func (m *Manager) finish(id string) {
	m.mu.Lock()
	r := m.runs[id]
	if r == nil || r.State == StateRunning {
		m.mu.Unlock()
		return
	}
	run := *r
	m.mu.Unlock()

	for _, c := range m.Companions {
		if f, ok := c.(Finisher); ok {
			ctx, cancel := context.WithTimeout(context.Background(), finishTimeout)
			f.Finish(ctx, run)
			cancel()
		}
	}
}

// begin starts the companions for a run and returns whether any has work
// pending, or nil when there are none.
func (m *Manager) begin(ctx context.Context, token uuid.UUID, id string) func() bool {
	if len(m.Companions) == 0 {
		return nil
	}

	m.mu.Lock()
	r := m.runs[id]
	var run Run
	if r != nil {
		run = *r
	}
	m.mu.Unlock()
	if r == nil {
		return nil
	}

	act := Activity{
		Submit: func(ctx context.Context, asset oam.Asset) (string, error) {
			return m.Engine.CreateAsset(ctx, token, asset)
		},
		Progress: func() (int, int) {
			m.mu.Lock()
			defer m.mu.Unlock()
			if r := m.runs[id]; r != nil {
				return r.Completed, r.Total
			}
			return 0, 0
		},
		Count: func(name string, n int) {
			m.mu.Lock()
			defer m.mu.Unlock()
			if r := m.runs[id]; r != nil {
				next := make(map[string]int, len(r.Activity)+1)
				for k, v := range r.Activity {
					next[k] = v
				}
				next[name] += n
				r.Activity = next
			}
		},
	}

	var pendings []func() bool
	for _, c := range m.Companions {
		if p := c.Begin(ctx, run, act); p != nil {
			pendings = append(pendings, p)
		}
	}
	return func() bool {
		for _, p := range pendings {
			if p() {
				return true
			}
		}
		return false
	}
}

func (m *Manager) poll(ctx context.Context, token uuid.UUID, id string, pending func() bool) {
	tick := time.NewTicker(orDefault(m.PollInterval, DefaultPollInterval))
	defer tick.Stop()
	settled, errs := 0, 0
	var holdFrom time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}

		sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		stats, err := m.Engine.SessionStats(sctx, token)
		// A failed poll may be the engine starting or busy, which is worth
		// waiting out; but an engine that answers its session list without
		// this session has said for certain that the run is gone (it was
		// restarted), and waiting would only keep the run's scope blocked.
		gone := false
		if err != nil || stats == nil {
			if live, lerr := m.Engine.ListSessions(sctx); lerr == nil && !slices.Contains(live, token) {
				gone = true
			}
		}
		cancel()
		if ctx.Err() != nil {
			return
		}

		m.mu.Lock()
		r := m.runs[id]
		if r == nil || r.State != StateRunning {
			m.mu.Unlock()
			return
		}

		now := m.now()
		end := ""
		switch {
		case gone:
			end, r.Error = StateLost, "the engine no longer has this session"
		case err != nil || stats == nil:
			if errs++; errs >= maxPollErrors {
				end, r.Error = StateFailed, fmt.Sprintf("the engine stopped answering: %v", err)
			}
		default:
			errs = 0
			stats.RLock()
			completed, total := stats.WorkItemsCompleted, stats.WorkItemsTotal
			r.Unanswered = slices.Clone(stats.UnansweredSources)
			stats.RUnlock()
			if completed != r.Completed || total != r.Total {
				r.LastProgressAt = now
			}

			r.Completed, r.Total = completed, total
			if total > 0 && completed >= total {
				settled++
			} else {
				settled = 0
			}
			switch {
			case settled >= settledPolls && m.HoldLimit >= 0 && pending != nil && pending() &&
				(holdFrom.IsZero() || now.Sub(holdFrom) < orDefault(m.HoldLimit, DefaultHoldLimit)):
				// the engine is done, but a companion is still working (an
				// unread document may yet give a lead): keep the run open
				if holdFrom.IsZero() {
					holdFrom = now
				}
			case settled >= settledPolls:
				end = StateFinished
			case now.Sub(r.LastProgressAt) > orDefault(m.IdleTimeout, DefaultIdleTimeout):
				end, r.Error = StateTimedOut, "no progress within the idle timeout"
			case now.Sub(r.StartedAt) > orDefault(m.MaxDuration, DefaultMaxDuration):
				end, r.Error = StateTimedOut, "the run exceeded its maximum duration"
			}
		}
		if end == "" {
			m.mu.Unlock()
			continue
		}

		r.State, r.EndedAt = end, now
		delete(m.cancels, id)
		m.record(r)
		m.mu.Unlock()
		_ = m.Engine.TerminateSession(context.Background(), token)
		return
	}
}
