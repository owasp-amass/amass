// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dispatcher

import (
	"errors"
	"log/slog"
	"math/rand"
	"sync"
	"time"

	"github.com/caffix/queue"
	"github.com/owasp-amass/amass/v5/engine/sessions"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oam "github.com/owasp-amass/open-asset-model"
)

type limits struct {
	MaxQueued    int
	LowWater     int
	PerSessBurst int
}

type dispatcher struct {
	sync.RWMutex
	log      *slog.Logger
	reg      et.Registry
	mgr      et.SessionManager
	done     chan struct{}
	wakes    wakes
	cqueue   queue.Queue
	cchan    chan *et.EventDataElement
	meta     *metaMap
	shuffler *rand.Rand
}

// wakes are the asset types the pump was asked to look at. Each is kept until
// the pump takes it, so a wake for one type never replaces another's.
type wakes struct {
	sync.Mutex
	pending map[oam.AssetType]bool
	later   map[oam.AssetType]bool // those to be pending in a moment (wakeLater)
	signal  chan struct{}          // holds one signal while any type is pending
}

func newWakes() wakes {
	return wakes{pending: map[oam.AssetType]bool{}, later: map[oam.AssetType]bool{}, signal: make(chan struct{}, 1)}
}

// take returns the pending types and forgets them.
func (w *wakes) take() []oam.AssetType {
	w.Lock()
	defer w.Unlock()

	types := make([]oam.AssetType, 0, len(w.pending))
	for atype := range w.pending {
		types = append(types, atype)
	}
	clear(w.pending)
	return types
}

// enqueueTeller is a session manager that tells of the assets its sessions
// put in their backlogs, including those queued without the dispatcher.
type enqueueTeller interface {
	OnEnqueue(fn func(sess et.Session, atype oam.AssetType))
}

func NewDispatcher(l *slog.Logger, r et.Registry, mgr et.SessionManager) et.Dispatcher {
	// Create a new random source
	shuffler := rand.New(rand.NewSource(time.Now().UnixNano()))

	d := &dispatcher{
		log:      l,
		reg:      r,
		mgr:      mgr,
		done:     make(chan struct{}),
		wakes:    newWakes(),
		cchan:    make(chan *et.EventDataElement, 1000),
		cqueue:   queue.NewQueue(),
		meta:     newMetaMap(),
		shuffler: shuffler,
	}

	if m, ok := mgr.(enqueueTeller); ok {
		m.OnEnqueue(d.signalScheduling)
	}

	// unguarded: the engine cannot run without this loop; a panic in it
	// stops the engine, where it is seen and the engine is started again
	go d.runPump()
	// unguarded: the engine cannot run without this loop; a panic in it
	// stops the engine, where it is seen and the engine is started again
	go d.updateMetaMap()
	// unguarded: the engine cannot run without this loop; a panic in it
	// stops the engine, where it is seen and the engine is started again
	go d.collectCompletedEvents()
	// unguarded: the engine cannot run without this loop; a panic in it
	// stops the engine, where it is seen and the engine is started again
	go d.processCompletedEvents()
	return d
}

func (d *dispatcher) Shutdown() {
	// Optional: add pool-level shutdown if you want explicit draining.
	select {
	case <-d.done:
		return
	default:
	}
	close(d.done)
}

func (d *dispatcher) DispatchEvent(e *et.Event) error {
	if e == nil || e.Entity == nil || e.Session == nil {
		return errors.New("the event cannot be nil and must include the entity and session")
	}

	// do not schedule the same asset more than once
	if e.Session.Backlog().Has(e.Entity) {
		return nil
	}

	if err := d.meta.InsertEntry(e.Session.ID().String(), e.Entity.ID, e.Meta); err != nil {
		return err
	}

	err := e.Session.Backlog().Enqueue(e.Entity)
	if err != nil {
		_ = d.meta.DeleteSessionEntry(e.Session.ID().String(), e.Entity.ID)
		return err
	}

	d.signalScheduling(e.Session, e.Entity.Asset.AssetType())
	return nil
}

// signalScheduling wakes the pump for an asset queued in the session's
// backlog, when the session's pipeline for its type runs low.
func (d *dispatcher) signalScheduling(sess et.Session, atype oam.AssetType) {
	pipe := sess.Pipelines()[atype]
	if pipe != nil && pipe.Queue.Len() <= int(limitsByAssetType(atype).LowWater) {
		d.wakePump(atype)
	}
}

// collectCompletedEvents moves finished events from the channel to the
// unbounded completion queue as they arrive, so a pipeline handing back an
// event never waits behind the acks.
func (d *dispatcher) collectCompletedEvents() {
	for {
		select {
		case <-d.done:
			return
		case e := <-d.cchan:
			d.cqueue.Append(e)
		}
	}
}

// processCompletedEvents acks the finished events, in the order they came.
func (d *dispatcher) processCompletedEvents() {
	for {
		select {
		case <-d.done:
			return
		case <-d.cqueue.Signal():
		}

		for {
			data, ok := d.cqueue.Next()
			if !ok {
				break
			}
			if ede, valid := data.(*et.EventDataElement); valid {
				d.completedCallback(ede)
			}
		}
	}
}

func (d *dispatcher) completedCallback(ede *et.EventDataElement) {
	// ack the completion in the backlog
	if err := ede.Event.Session.Backlog().Ack(ede.Event.Entity, false); err == nil {
		_ = d.meta.DeleteSessionEntry(ede.Event.Session.ID().String(), ede.Event.Entity.ID)
	}

	atype := ede.Event.Entity.Asset.AssetType()
	if ap, ok := ede.Ref.(*et.AssetPipeline); ok {
		if ap.Queue.Len() <= int(limitsByAssetType(atype).LowWater) {
			d.wakePump(atype)
		}
	}

	if err := ede.Error; err != nil {
		ede.Event.Session.Log().Error("event handling failed", "error", err, slog.Group("event", "name", ede.Event.Name))
	}
}

func (d *dispatcher) wakePump(atype oam.AssetType) {
	d.wakes.Lock()
	d.wakes.pending[atype] = true
	d.wakes.Unlock()

	select {
	case d.wakes.signal <- struct{}{}:
	default:
	}
}

// pumpRetry is how long the pump waits before it looks again at a type whose
// backlog could not be read.
const pumpRetry = time.Second

// wakeLater wakes the pump for the type after pumpRetry, once however often it
// is asked meanwhile.
func (d *dispatcher) wakeLater(atype oam.AssetType) {
	d.wakes.Lock()
	defer d.wakes.Unlock()

	if d.wakes.later[atype] {
		return
	}
	d.wakes.later[atype] = true
	time.AfterFunc(pumpRetry, func() {
		d.wakes.Lock()
		delete(d.wakes.later, atype)
		d.wakes.Unlock()
		d.wakePump(atype)
	})
}

func (d *dispatcher) runPump() {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()

	for {
		select {
		case <-d.done:
			return
		case <-d.wakes.signal:
			for _, atype := range d.wakes.take() {
				d.pump(atype)
			}
		case <-tick.C:
			for _, atype := range oam.AssetList {
				d.pump(atype)
			}
		}
	}
}

// pump fills the type's pipelines, a burst per session in turn. After as many
// rounds as fill an empty pipeline, the type waits for the others' turns.
func (d *dispatcher) pump(atype oam.AssetType) {
	limits := limitsByAssetType(atype)
	for range max(1, limits.MaxQueued/limits.PerSessBurst) {
		if !d.pumpOnce(atype) {
			return
		}
	}
	d.wakePump(atype)
}

// pumpOnce claims up to a burst of each session's queued assets of the type
// into its pipeline, and reports whether another round may claim more.
func (d *dispatcher) pumpOnce(atype oam.AssetType) bool {
	limits := limitsByAssetType(atype)
	if limits == nil {
		return false
	}

	stats, err := d.snapshotSessBacklogStats(atype)
	if err != nil {
		return false
	}

	// build a list of the session IDs
	sids := make([]string, 0, len(stats))
	for sid := range stats {
		sids = append(sids, sid)
	}

	// shuffle the sessions for random selection
	d.shuffler.Shuffle(len(sids), func(i, j int) {
		sids[i], sids[j] = sids[j], sids[i]
	})

	var more bool
	for _, sess := range sids {
		s := stats[sess]
		if s.Queued == 0 {
			// there are zero entities to claim from the backlog
			continue
		}

		pipe := s.Session.Pipelines()[atype]
		numOfClaims := int(limits.MaxQueued) - pipe.Queue.Len()
		if numOfClaims <= 0 {
			continue
		}
		numOfClaims = min(numOfClaims, limits.PerSessBurst)

		entities, err := s.Session.Backlog().ClaimNext(atype, numOfClaims)
		if err != nil {
			if !errors.Is(err, sessions.ErrNoEntitiesClaimed) && !s.Session.Done() {
				d.wakeLater(atype)
			}
			continue
		}

		refused := false
		for _, ent := range entities {
			a := ent.Asset
			name := string(atype) + ": " + a.Key()
			meta, _ := d.meta.GetEntry(sess, ent.ID)

			event := &et.Event{
				Name:       name,
				Entity:     ent,
				Meta:       meta,
				Dispatcher: d,
				Session:    s.Session,
			}

			data := et.NewEventDataElement(event)
			data.Exit = d.cchan
			data.Ref = pipe // keep a ref to the pipeline
			if err := pipe.Queue.Append(data); err != nil {
				// entity is returned to the backlog in a queued state
				_ = s.Session.Backlog().Release(ent, atype, false)
				refused = true
			}
		}
		if !refused && len(entities) == numOfClaims && pipe.Queue.Len() < limits.MaxQueued {
			more = true
		}
	}
	return more
}

type sessStatsMap map[string]sessBacklogStats

type sessBacklogStats struct {
	Session   et.Session
	Queued    int64
	Leased    int64
	Processed int64
}

// snapshotSessBacklogStats returns a point-in-time map of sessions and
// their current stats from the backlog.
func (d *dispatcher) snapshotSessBacklogStats(atype oam.AssetType) (sessStatsMap, error) {
	sessions := d.mgr.GetSessions()

	stats := make(sessStatsMap, len(sessions))
	for _, sess := range sessions {
		if queued, leased, done, err := sess.Backlog().Counts(atype); err == nil {
			stats[sess.ID().String()] = sessBacklogStats{
				Session:   sess,
				Queued:    queued,
				Leased:    leased,
				Processed: done,
			}
		} else if !sess.Done() {
			d.wakeLater(atype)
		}
	}

	if len(stats) == 0 {
		return nil, errors.New("failed to acquire the stats")
	}
	return stats, nil
}

func (d *dispatcher) updateMetaMap() {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()

	for {
		select {
		case <-d.done:
			return
		case <-tick.C:
			d.removeKilledSessions()
		}
	}
}

func (d *dispatcher) removeKilledSessions() {
	var sids []string

	for _, sess := range d.mgr.GetSessions() {
		sids = append(sids, sess.ID().String())
	}

	d.meta.RemoveInactiveSessions(sids)
}

func limitsByAssetType(atype oam.AssetType) *limits {
	switch atype {
	case oam.FQDN:
		fallthrough
	case oam.IPAddress:
		return &limits{
			MaxQueued:    200,
			LowWater:     100,
			PerSessBurst: 10,
		}
	case oam.Service:
		fallthrough
	case oam.TLSCertificate:
		fallthrough
	case oam.URL:
		return &limits{
			MaxQueued:    100,
			LowWater:     25,
			PerSessBurst: 5,
		}
	}

	return &limits{
		MaxQueued:    20,
		LowWater:     5,
		PerSessBurst: 1,
	}
}
