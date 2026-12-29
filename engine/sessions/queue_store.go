// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"context"
	"errors"
	"maps"
	"sync"
	"sync/atomic"
	"time"

	"github.com/owasp-amass/asset-db/repository"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// backlogStore keeps a backlog's items by entity ID: the session's local
// backlog database, or a work queue in the Asset Database.
type backlogStore interface {
	Has(ctx context.Context, entityID string) (bool, error)
	Enqueue(ctx context.Context, atype oam.AssetType, entityID string) error
	// ClaimNext leases up to n items, oldest first; a ttl of zero or less
	// leases them until they are acked or released.
	ClaimNext(ctx context.Context, atype oam.AssetType, owner string, n int, ttl time.Duration) ([]string, error)
	Ack(ctx context.Context, entityID, owner string) error
	Release(ctx context.Context, entityID, owner string) error
	Counts(ctx context.Context, atype oam.AssetType) (queued, leased, done int64, err error)
	// Done returns those of the entity IDs whose items are done.
	Done(ctx context.Context, entityIDs ...string) (map[string]bool, error)
	Close() error
}

// queueLeaseTTL is how long a claim on the database's work queue lasts
// unless renewed. A claim without a time to live is renewed every third of
// it while the session lives, so it lasts until acked or released, and an
// engine that stops leaves its items for the queue's other workers.
const queueLeaseTTL = 2 * time.Minute

// queueCountsFresh is how long the queue's counts are reused, so a pump
// asking about every kind of asset in turn, and every completion waking it,
// read the queue once a second at most.
const queueCountsFresh = time.Second

// queueStore is a backlog kept in the Asset Database's work queue, which
// the engines sharing the database can work on together.
type queueStore struct {
	q     repository.WorkQueue
	queue string

	mu     sync.Mutex
	owners map[string]bool // the owners whose leases are renewed
	// unacked are finished items whose ack failed (a slow database), by
	// key, with the owner given; renew retries them, since their leases
	// would otherwise be renewed for good and the run would never end.
	unacked map[string]string
	// counts are the queue's counts by kind, read at countsAt and reused
	// for fresh; countsErr is the read's failure, reused the same way, so
	// a slow database is not asked again for every kind in turn.
	counts    dbt.WorkByKind
	countsErr error
	countsAt  time.Time
	fresh     time.Duration
	// arrived is when each kind last had an item queued that the counts,
	// read before then, may not show (Counts)
	arrived map[string]time.Time
	stop    chan struct{}
	wg      sync.WaitGroup
	once    sync.Once
	// keep leaves the queue in the database on Close, for the job's other
	// workers.
	keep atomic.Bool
}

func newQueueStore(q repository.WorkQueue, queue string) *queueStore {
	qs := &queueStore{q: q, queue: queue, owners: map[string]bool{}, unacked: map[string]string{},
		fresh: queueCountsFresh, arrived: map[string]time.Time{}, stop: make(chan struct{})}
	qs.wg.Add(1)
	// unguarded: the engine cannot run without this loop; a panic in it
	// stops the engine, where it is seen and the engine is started again
	go qs.renew(queueLeaseTTL / 3)
	return qs
}

// renew retries the acks that failed, then extends the leases of the owners
// that claimed without a time to live, every interval until the store
// closes.
func (qs *queueStore) renew(interval time.Duration) {
	defer qs.wg.Done()
	t := time.NewTicker(interval)
	defer t.Stop()

	for {
		select {
		case <-qs.stop:
			return
		case <-t.C:
		}

		qs.retryAcks(interval)
		qs.mu.Lock()
		owners := make([]string, 0, len(qs.owners))
		for o := range qs.owners {
			owners = append(owners, o)
		}
		qs.mu.Unlock()

		for _, o := range owners {
			ctx, cancel := context.WithTimeout(context.Background(), interval)
			_, _ = qs.q.RenewWork(ctx, qs.queue, o, queueLeaseTTL)
			cancel()
		}
	}
}

// retryAcks acks again the finished items whose ack failed, giving each try
// at most timeout. An item no longer leased (its lease expired and another
// worker took it) is dropped.
func (qs *queueStore) retryAcks(timeout time.Duration) {
	qs.mu.Lock()
	pending := make(map[string]string, len(qs.unacked))
	for k, o := range qs.unacked {
		pending[k] = o
	}
	qs.mu.Unlock()

	for key, owner := range pending {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		err := qs.q.AckWork(ctx, qs.queue, key, owner)
		cancel()
		if err == nil || errors.Is(err, dbt.ErrWorkNotLeased) {
			qs.mu.Lock()
			delete(qs.unacked, key)
			qs.mu.Unlock()
		}
	}
}

func (qs *queueStore) Has(ctx context.Context, entityID string) (bool, error) {
	found, err := qs.q.HasWork(ctx, qs.queue, entityID)
	return found[entityID], err
}

func (qs *queueStore) Enqueue(ctx context.Context, atype oam.AssetType, entityID string) error {
	err := qs.q.EnqueueWork(ctx, qs.queue, string(atype), entityID)
	if err == nil {
		qs.noteArrived(string(atype))
	}
	return err
}

// noteArrived records that the kind may have a queued item the counts, read
// before it, do not show.
func (qs *queueStore) noteArrived(kind string) {
	qs.mu.Lock()
	defer qs.mu.Unlock()
	qs.arrived[kind] = time.Now()
}

func (qs *queueStore) ClaimNext(ctx context.Context, atype oam.AssetType, owner string, n int,
	ttl time.Duration) ([]string, error) {
	if n <= 0 {
		return nil, nil
	}
	if owner == "" {
		owner = "default"
	}
	kind := string(atype)
	qs.mu.Lock()
	if ttl <= 0 {
		ttl = queueLeaseTTL
		qs.owners[owner] = true
	}
	// forgotten before the claim, so an item queued during it is noted again
	_, arrived := qs.arrived[kind]
	delete(qs.arrived, kind)
	qs.mu.Unlock()

	ids, err := qs.q.ClaimWork(ctx, qs.queue, kind, owner, n, ttl)
	if arrived && (err != nil || len(ids) >= n) {
		qs.noteArrived(kind) // the claim may have left some
	}
	return ids, err
}

func (qs *queueStore) Ack(ctx context.Context, entityID, owner string) error {
	err := qs.q.AckWork(ctx, qs.queue, entityID, owner)
	if err != nil && !errors.Is(err, dbt.ErrWorkNotLeased) {
		qs.mu.Lock()
		qs.unacked[entityID] = owner
		qs.mu.Unlock()
	}
	return err
}

func (qs *queueStore) Release(ctx context.Context, entityID, owner string) error {
	return qs.q.ReleaseWork(ctx, qs.queue, entityID, owner)
}

// Counts reads the counts of every kind at once and reuses them for the
// store's fresh period. A kind with an item queued since they were read has
// at least one queued, so the pump does not pass over it.
func (qs *queueStore) Counts(ctx context.Context, atype oam.AssetType) (queued, leased, done int64, err error) {
	qs.mu.Lock()
	byKind, err := qs.counts, qs.countsErr
	fresh := !qs.countsAt.IsZero() && time.Since(qs.countsAt) < qs.fresh
	// read with the counts it adds to: another reader may replace both
	_, arrived := qs.arrived[string(atype)]
	qs.mu.Unlock()
	if !fresh {
		read := time.Now()
		byKind, err = qs.q.CountWorkByKind(ctx, qs.queue)
		qs.mu.Lock()
		switch {
		case read.Before(qs.countsAt):
			// another read started later, and its counts stay
		case err != nil:
			// the last good counts stay, for when the database answers again
			qs.countsErr, qs.countsAt = err, read
		default:
			qs.counts, qs.countsErr, qs.countsAt = byKind, nil, read
			// these counts show what was queued before they were read
			maps.DeleteFunc(qs.arrived, func(_ string, at time.Time) bool { return at.Before(read) })
		}
		qs.mu.Unlock()
	}
	if err != nil {
		return 0, 0, 0, err
	}

	c := byKind[string(atype)]
	if c.Queued == 0 && fresh && arrived {
		c.Queued = 1
	}
	return c.Queued, c.Leased, c.Done, nil
}

// Done asks the queue which of the entities' items are done.
func (qs *queueStore) Done(ctx context.Context, entityIDs ...string) (map[string]bool, error) {
	return qs.q.WorkDone(ctx, qs.queue, entityIDs...)
}

// Close stops renewing the leases and deletes the queue, unless it is kept.
func (qs *queueStore) Close() error {
	var err error
	qs.once.Do(func() {
		close(qs.stop)
		qs.wg.Wait()
		if qs.keep.Load() {
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		err = qs.q.DeleteQueue(ctx, qs.queue)
	})
	return err
}
