// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dispatcher

import (
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"sync"

	"github.com/caffix/queue"
	"github.com/google/uuid"
	"github.com/owasp-amass/amass/v6/engine/sessions"
	et "github.com/owasp-amass/amass/v6/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// fakeBacklog keeps each entity's state in memory, in the order enqueued.
type fakeBacklog struct {
	mu         sync.Mutex
	order      []*dbt.Entity
	state      map[string]string
	enqueues   int
	enqueueErr error
	claimErr   error
	countsErr  error
	acked      []string
	released   []string
}

func newFakeBacklog() *fakeBacklog { return &fakeBacklog{state: map[string]string{}} }

func (b *fakeBacklog) Has(e *dbt.Entity) bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	_, ok := b.state[e.ID]
	return ok
}

func (b *fakeBacklog) Enqueue(e *dbt.Entity) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.enqueueErr != nil {
		return b.enqueueErr
	}
	b.enqueues++
	if _, ok := b.state[e.ID]; !ok {
		b.order = append(b.order, e)
	}
	b.state[e.ID] = "queued"
	return nil
}

func (b *fakeBacklog) ClaimNext(atype oam.AssetType, num int) ([]*dbt.Entity, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.claimErr != nil {
		return nil, b.claimErr
	}
	var out []*dbt.Entity
	for _, e := range b.order {
		if len(out) == num {
			break
		}
		if e.Asset.AssetType() == atype && b.state[e.ID] == "queued" {
			b.state[e.ID] = "leased"
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return nil, sessions.ErrNoEntitiesClaimed
	}
	return out, nil
}

func (b *fakeBacklog) Ack(e *dbt.Entity, _ bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.state[e.ID] = "done"
	b.acked = append(b.acked, e.ID)
	return nil
}

func (b *fakeBacklog) Release(e *dbt.Entity, _ oam.AssetType, _ bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.state[e.ID] = "queued"
	b.released = append(b.released, e.ID)
	return nil
}

func (b *fakeBacklog) Finished(ids ...string) map[string]bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	out := map[string]bool{}
	for _, id := range ids {
		if b.state[id] == "done" {
			out[id] = true
		}
	}
	return out
}

func (b *fakeBacklog) Counts(atype oam.AssetType) (queued, leased, done int64, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.countsErr != nil {
		return 0, 0, 0, b.countsErr
	}
	for _, e := range b.order {
		if e.Asset.AssetType() != atype {
			continue
		}
		switch b.state[e.ID] {
		case "queued":
			queued++
		case "leased":
			leased++
		case "done":
			done++
		}
	}
	return
}

func (b *fakeBacklog) Close() error { return nil }

// fakeSession is the part of et.Session the dispatcher uses.
type fakeSession struct {
	et.Session
	id        uuid.UUID
	backlog   *fakeBacklog
	pipelines et.SessionPipelines
}

func newFakeSession() *fakeSession {
	pipes := et.SessionPipelines{}
	for _, atype := range oam.AssetList {
		pipes[atype] = &et.AssetPipeline{Queue: et.NewPipelineQueue()}
	}
	return &fakeSession{id: uuid.New(), backlog: newFakeBacklog(), pipelines: pipes}
}

func (s *fakeSession) ID() uuid.UUID                               { return s.id }
func (s *fakeSession) Backlog() et.Backlog                         { return s.backlog }
func (s *fakeSession) Pipelines() et.SessionPipelines              { return s.pipelines }
func (s *fakeSession) Log() *slog.Logger                           { return slog.New(slog.NewTextHandler(io.Discard, nil)) }
func (s *fakeSession) Done() bool                                  { return false }
func (s *fakeSession) queue(atype oam.AssetType) *et.PipelineQueue { return s.pipelines[atype].Queue }

type fakeManager struct {
	et.SessionManager
	sessions []et.Session
}

func (m *fakeManager) GetSessions() []et.Session { return m.sessions }

// newTestDispatcher builds the dispatcher without its background
// goroutines, so each test drives the steps itself.
func newTestDispatcher(sessions ...*fakeSession) *dispatcher {
	mgr := &fakeManager{}
	for _, s := range sessions {
		mgr.sessions = append(mgr.sessions, s)
	}
	return &dispatcher{
		log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		mgr:      mgr,
		done:     make(chan struct{}),
		wakes:    newWakes(),
		cchan:    make(chan *et.EventDataElement, 1000),
		cqueue:   queue.NewQueue(),
		meta:     newMetaMap(),
		shuffler: rand.New(rand.NewSource(1)),
	}
}

func fqdn(id int) *dbt.Entity {
	return &dbt.Entity{ID: fmt.Sprint(id), Asset: &oamdns.FQDN{Name: fmt.Sprintf("host%d.example.com", id)}}
}

// woken returns the type the pump was woken for, when it was for one.
func woken(d *dispatcher) (oam.AssetType, bool) {
	select {
	case <-d.wakes.signal:
	default:
		return "", false
	}
	if types := d.wakes.take(); len(types) == 1 {
		return types[0], true
	}
	return "", false
}
