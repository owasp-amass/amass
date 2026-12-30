// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/owasp-amass/amass/v6/config"
	client "github.com/owasp-amass/amass/v6/engine/api/client/v1"
	et "github.com/owasp-amass/amass/v6/engine/types"
	oam "github.com/owasp-amass/open-asset-model"
)

type fakeEngine struct {
	mu         sync.Mutex
	sessions   map[uuid.UUID]*et.SessionStats
	seeded     []oam.Asset
	terminated []uuid.UUID
	seedErr    error
	listErr    error
	configs    []*config.Config
	// reuse, when set, is the session NewSession gives, as the engine does
	// when one of its sessions already works on the scope's job
	reuse uuid.UUID
}

func newFake() *fakeEngine { return &fakeEngine{sessions: map[uuid.UUID]*et.SessionStats{}} }

func (f *fakeEngine) NewSession(_ context.Context, cfg *config.Config) (*client.CreateSessionResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.configs = append(f.configs, cfg)
	if f.reuse != uuid.Nil {
		return &client.CreateSessionResponse{SessionToken: f.reuse.String(), JobID: f.reuse.String(), Joined: true},
			nil
	}
	id := uuid.New()
	f.sessions[id] = &et.SessionStats{}
	return &client.CreateSessionResponse{SessionToken: id.String(), JobID: id.String()}, nil
}

func (f *fakeEngine) SessionWorkers(_ context.Context, token uuid.UUID) ([]et.WorkerStats, error) {
	return []et.WorkerStats{{Worker: token.String(), Live: true, Leased: 2, Done: 5}}, nil
}

func (f *fakeEngine) SessionScope(context.Context, uuid.UUID, oam.AssetType) ([]oam.Asset, error) {
	return nil, nil
}

func (f *fakeEngine) SessionStanding(context.Context, uuid.UUID, string) (*et.StandingReport, error) {
	return &et.StandingReport{Standing: et.InScope, Own: et.InScope}, nil
}

func (f *fakeEngine) CreateAsset(_ context.Context, _ uuid.UUID, a oam.Asset) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.seedErr != nil {
		return "", f.seedErr
	}

	f.seeded = append(f.seeded, a)
	return "1", nil
}

func (f *fakeEngine) SessionStats(_ context.Context, id uuid.UUID) (*et.SessionStats, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.sessions[id]
	if !ok {
		return nil, errors.New("no session")
	}

	return &et.SessionStats{WorkItemsCompleted: s.WorkItemsCompleted, WorkItemsTotal: s.WorkItemsTotal}, nil
}

func (f *fakeEngine) TerminateSession(_ context.Context, id uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.sessions, id)
	f.terminated = append(f.terminated, id)
	return nil
}

// ended waits for the engine to have ended n sessions and returns those
// it ended. A run's state is recorded before its session is ended, so a
// test that has seen the state can be ahead of the session's end.
func (f *fakeEngine) ended(n int) []uuid.UUID {
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.mu.Lock()
		got := append([]uuid.UUID(nil), f.terminated...)
		f.mu.Unlock()
		if len(got) >= n || time.Now().After(deadline) {
			return got
		}

		time.Sleep(5 * time.Millisecond)
	}
}

func (f *fakeEngine) ListSessions(context.Context) ([]uuid.UUID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []uuid.UUID
	for id := range f.sessions {
		out = append(out, id)
	}

	return out, nil
}

func (f *fakeEngine) progress(id string, done, total int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.sessions[uuid.MustParse(id)]
	s.WorkItemsCompleted, s.WorkItemsTotal = done, total
}

func waitState(t *testing.T, m *Manager, id, state string) Run {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if r, _ := m.Get(id); r.State == state {
			return r
		}

		time.Sleep(5 * time.Millisecond)
	}

	r, _ := m.Get(id)
	t.Fatalf("run %s is %s, want %s", id, r.State, state)
	return r
}

func newManager(f *fakeEngine, journal string) *Manager {
	return &Manager{Engine: f, Config: func() (*config.Config, error) { return config.NewConfig(), nil },
		Journal: journal, PollInterval: time.Millisecond, IdleTimeout: time.Hour}
}
