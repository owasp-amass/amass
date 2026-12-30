// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/google/uuid"
	et "github.com/owasp-amass/amass/v6/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamnet "github.com/owasp-amass/open-asset-model/network"
)

// The neighborhood sweep (IPAddressSweep) probes addresses around a located
// host. In a netblock the scope holds, every address is fair game, so the
// sweeps there could add up to the whole network: a /16 is 65,536 addresses,
// and some networks answer reverse DNS for every one of them. The sweep
// budget bounds how much of a netblock in scope one session sweeps, and
// refunds it as evidence accrues: a swept address that turns out to host
// something (a forward DNS name, a service) earns more exploration, so
// dense space keeps expanding while dead space drains the budget and stops.
// An address that answers only reverse DNS earns nothing. The host a sweep
// is around is judged the same way and costs nothing (locate).
//
// The budget is per session and per netblock and lives only in memory for
// the life of the enumeration. It is operational throttling of the sweep,
// not a review artifact.
const (
	// SweepSeedWindow is the budget a netblock starts with: one sweep
	// window, enough to probe the neighborhood of the first located host.
	SweepSeedWindow = 64
	// sweepRefundPerHit is the budget returned for each swept address later
	// confirmed to host a real asset.
	sweepRefundPerHit = 64
	// sweepBudgetCeiling caps a netblock's outstanding budget.
	sweepBudgetCeiling = 4096
	// sweepNetblockMax caps how many addresses of one netblock a session
	// sweeps in all, however many hits refund its budget.
	sweepNetblockMax = 4096
	// sweepRecheckEvery is how often a netblock whose budget runs short
	// checks its swept addresses for hits.
	sweepRecheckEvery = 30 * time.Second
	// sweepSettle is how long a swept address has to show a hit once the
	// session has finished its own work on it; after it, one without a hit
	// is dead and is not checked again. An address still waiting for its
	// handlers is never judged: under load that wait is longer than any
	// fixed time.
	sweepSettle = 2 * time.Minute
	// sweepPruneAge is how long after its work was seen finished a dead
	// address may be removed (pruneDead).
	sweepPruneAge = 10 * time.Minute
)

// SweepDB is the read access the budget's refunds need; asset-db
// repositories (what Session.DB() returns) satisfy it.
type SweepDB interface {
	FindEntityById(ctx context.Context, id string) (*dbt.Entity, error)
	FindEntitiesByContent(ctx context.Context, atype oam.AssetType, since time.Time, limit int, filters dbt.ContentFilters) ([]*dbt.Entity, error)
	FindEntityTags(ctx context.Context, entity *dbt.Entity, since time.Time, names ...string) ([]*dbt.EntityTag, error)
	IncomingEdges(ctx context.Context, entity *dbt.Entity, since time.Time, labels ...string) ([]*dbt.Edge, error)
	OutgoingEdges(ctx context.Context, entity *dbt.Entity, since time.Time, labels ...string) ([]*dbt.Edge, error)
	DeleteEntity(ctx context.Context, id string) error
}

// SweepWork tells what the session still has to do: whether an entity was
// put in its backlog, and which entities' work is finished. A session's
// backlog (Session.Backlog()) satisfies it.
type SweepWork interface {
	Has(e *dbt.Entity) bool
	Finished(ids ...string) map[string]bool
}

type nbBudget struct {
	remaining int
	// granted is how many addresses the netblock has been swept for.
	granted int
	checked time.Time
	// pending are the swept addresses not yet confirmed or found dead, with
	// when each was swept; examined are those of them whose own work the
	// session has finished, with when that was first seen; done are those
	// confirmed or found dead; dead are those found dead and not yet
	// removed, with when each was seen examined.
	pending  map[string]time.Time
	examined map[string]time.Time
	done     map[string]bool
	dead     map[string]time.Time
	// gone are the dead addresses removed, which are not swept again
	gone map[string]bool
	// centers are the hosts the netblock's sweep requests were around
	// (locate), and hit the addresses, swept or such a host, confirmed to
	// host a real asset.
	centers map[string]bool
	hit     map[string]bool
	// waiting are the sweep requests the budget has not covered, in the
	// order of their turns, and queued the same requests by the address
	// they are around, so one neighborhood waits once; counts are what
	// became of the netblock's requests.
	waiting []*sweepRequest
	queued  map[string]*sweepRequest
	counts  sweepCounts
}

// spend debits up to want addresses from the budget and returns how many:
// 0 when it is empty or the netblock was swept to its limit. The caller
// holds the budget's lock.
func (e *nbBudget) spend(want int) int {
	grant := min(want, e.remaining, sweepNetblockMax-e.granted)
	if grant <= 0 {
		return 0
	}

	e.remaining -= grant
	e.granted += grant
	return grant
}

// SweepBudget holds one session's per-netblock sweep budgets.
type SweepBudget struct {
	mu   sync.Mutex
	sess et.Session
	nb   map[string]*nbBudget
	// watching is set while the watcher that removes the dead addresses
	// left at the end of the session runs (watch)
	watching bool
	// swept are the addresses the session's sweeps have already stored or
	// found stored (SweepNew)
	swept map[string]bool
	// named are the addresses out of scope already asked for their names
	// (SubmitSwept)
	named map[string]bool
}

// sessionID is the budget's session's ID, or the nil UUID without one.
func (b *SweepBudget) sessionID() uuid.UUID {
	if b.sess == nil {
		return uuid.Nil
	}
	return b.sess.ID()
}

// sweepBudgets holds every live session's budget, keyed by session ID string.
var sweepBudgets sync.Map

// SweepBudgetFor returns the sweep budget for a session, creating it on first
// use; budgets of sessions that are done are dropped then.
func SweepBudgetFor(sess et.Session) *SweepBudget {
	id := sess.ID().String()
	if v, ok := sweepBudgets.Load(id); ok {
		return v.(*SweepBudget)
	}

	sweepBudgets.Range(func(k, v any) bool {
		if s := v.(*SweepBudget).sess; s != nil && s.Done() {
			sweepBudgets.Delete(k)
		}
		return true
	})

	b := &SweepBudget{sess: sess, nb: make(map[string]*nbBudget)}
	actual, _ := sweepBudgets.LoadOrStore(id, b)
	return actual.(*SweepBudget)
}

// Seed gives a netblock its starting budget the first time it is swept; a
// netblock already tracked keeps the budget it has earned.
func (b *SweepBudget) Seed(cidr string, window int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.nb[cidr]; !ok {
		b.nb[cidr] = &nbBudget{remaining: window, pending: map[string]time.Time{}, examined: map[string]time.Time{},
			done: map[string]bool{}, dead: map[string]time.Time{}, gone: map[string]bool{}, centers: map[string]bool{},
			hit: map[string]bool{}, queued: map[string]*sweepRequest{}}
	}
}

// TrySpend grants up to want addresses from the netblock's budget and debits
// them, returning how many may be swept now: 0 when the netblock has no
// budget left, has been swept for sweepNetblockMax addresses, or was never
// seeded.
func (b *SweepBudget) TrySpend(cidr string, want int) int {
	if want <= 0 {
		return 0
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	e, ok := b.nb[cidr]
	if !ok {
		return 0
	}
	return e.spend(want)
}

// RecordSwept notes that addr was swept within cidr, pending a check of
// whether it hosts a real asset. Addresses outside a tracked netblock, and
// ones already recorded, are ignored.
func (b *SweepBudget) RecordSwept(cidr, addr string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if e, ok := b.nb[cidr]; ok && !e.done[addr] {
		if _, seen := e.pending[addr]; !seen {
			e.pending[addr] = time.Now()
		}
	}
}

// recheck refunds the netblock's budget by how many of its pending swept
// addresses have turned out to host a real asset, at most once per
// sweepRecheckEvery. A pending address is judged only once the session has
// finished its own work on it (work): one that then has had sweepSettle to
// show a hit and has none is dead, and once sweepPruneAge has passed, it
// is removed when this session (started at since) stored it and nothing
// else was recorded about it (pruneDead). One still waiting for its
// handlers stays pending, so it is neither removed before anything looked
// at it nor denied the refund a late hit earns. It reports whether it
// refunded anything.
func (b *SweepBudget) recheck(ctx context.Context, db SweepDB, work SweepWork, cidr string, since, now time.Time) bool {
	b.mu.Lock()
	e, ok := b.nb[cidr]
	if !ok || db == nil || now.Sub(e.checked) < sweepRecheckEvery {
		b.mu.Unlock()
		return false
	}

	e.checked = now
	pending := make(map[string]time.Time, len(e.pending))
	for addr, at := range e.pending {
		pending[addr] = at
	}
	examined := make(map[string]time.Time, len(e.examined))
	for addr, at := range e.examined {
		examined[addr] = at
	}
	var prune []string
	for addr, at := range e.dead {
		if now.Sub(at) >= sweepPruneAge {
			prune = append(prune, addr)
		}
	}
	b.mu.Unlock()

	hits := 0
	var confirmed []string
	dead := map[string]time.Time{}
	waiting := map[string]string{} // address -> its entity's ID
	for addr, at := range pending {
		if ctx.Err() != nil {
			break
		}
		ent := sweptAddress(ctx, db, addr)
		switch {
		case ent == nil:
			// not stored: no work will show anything of it
			if now.Sub(at) >= sweepSettle {
				dead[addr] = at
			}
		case sweepConfirmed(ctx, db, ent):
			hits++
			confirmed = append(confirmed, addr)
		default:
			waiting[addr] = ent.ID
		}
	}
	var seen []string
	for addr := range finishedWork(work, waiting) {
		if at, ok := examined[addr]; !ok {
			seen = append(seen, addr)
		} else if now.Sub(at) >= sweepSettle {
			dead[addr] = at
		}
	}
	var settled, removed []string
	for _, addr := range prune {
		if ctx.Err() != nil {
			break
		}
		switch pruneDead(ctx, db, work, b.sessionID(), addr, since, now.Add(-sweepPruneQuiet)) {
		case pruneRemoved:
			removed = append(removed, addr)
			settled = append(settled, addr)
		case pruneKept:
			settled = append(settled, addr)
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	for _, addr := range confirmed {
		delete(e.pending, addr)
		delete(e.examined, addr)
		e.done[addr] = true
		e.hit[addr] = true
	}
	for _, addr := range seen {
		if _, ok := e.pending[addr]; ok {
			e.examined[addr] = now
		}
	}
	for addr, at := range dead {
		delete(e.pending, addr)
		delete(e.examined, addr)
		e.done[addr] = true
		e.dead[addr] = at
	}
	// one with work still to do stays dead, to be tried again
	for _, addr := range settled {
		delete(e.dead, addr)
	}
	for _, addr := range removed {
		e.gone[addr] = true
	}
	if hits > 0 {
		e.remaining = min(e.remaining+hits*sweepRefundPerHit, sweepBudgetCeiling)
		e.counts.hits += hits
	}
	return hits > 0
}

// finishedWork returns those of the addresses whose own work the session
// has finished; waiting maps each address to its entity's ID. Without work
// to ask, none has.
func finishedWork(work SweepWork, waiting map[string]string) map[string]bool {
	out := map[string]bool{}
	if work == nil || len(waiting) == 0 {
		return out
	}

	ids := make([]string, 0, len(waiting))
	for _, id := range waiting {
		ids = append(ids, id)
	}
	done := work.Finished(ids...)
	for addr, id := range waiting {
		if done[id] {
			out[addr] = true
		}
	}
	return out
}

// sweptAddress returns the stored entity of a swept address, or nil.
func sweptAddress(ctx context.Context, db SweepDB, addr string) *dbt.Entity {
	ents, err := db.FindEntitiesByContent(ctx, oam.IPAddress, time.Time{}, 1, dbt.ContentFilters{"address": addr})
	if err != nil || len(ents) == 0 {
		return nil
	}
	return ents[0]
}

// saysNoHost reports whether a relation from a swept address says nothing
// of a host being there: its reverse DNS record, which every swept address
// is given whether or not the lookup is answered, and where a geolocation
// source places it, which any address can be given. The budget's hits
// (sweepConfirmed) and the removal of the dead addresses (pruneDead) go by
// the same rule.
func saysNoHost(rel oam.Relation) bool {
	if rel == nil {
		return false
	}
	switch rel.Label() {
	case "ptr_record", "geolocation":
		return true
	}
	return false
}

// sweepConfirmed reports whether a swept address hosts a real asset: a
// forward DNS name resolves to it, or it has a relation that says a host
// is there (saysNoHost), such as a probed service. A swept address is
// stored either way, and its reverse DNS alias is linked before the query
// is answered, so neither counts.
func sweepConfirmed(ctx context.Context, db SweepDB, ip *dbt.Entity) bool {
	if in, _ := db.IncomingEdges(ctx, ip, time.Time{}, "dns_record"); len(in) > 0 {
		return true
	}

	out, _ := db.OutgoingEdges(ctx, ip, time.Time{})
	for _, edge := range out {
		if !saysNoHost(edge.Relation) {
			return true
		}
	}
	return false
}

// ScopeNetblock returns the most specific netblock in the session's scope
// that holds addr.
func ScopeNetblock(sess et.Session, addr netip.Addr) (string, bool) {
	var best *oamnet.Netblock
	for _, nb := range sess.Scope().Netblocks() {
		if nb != nil && nb.CIDR.Contains(addr) && (best == nil || nb.CIDR.Bits() > best.CIDR.Bits()) {
			best = nb
		}
	}
	if best == nil {
		return "", false
	}
	return best.CIDR.String(), true
}

// BudgetedSweep sweeps size addresses around addr (IPAddressSweep). When
// addr is in a netblock the scope holds, the sweep spends that netblock's
// budget instead: it sweeps only the addresses no earlier sweep reached, as
// far as the budget goes, and records them for the refunds, so the sweeps
// around many hosts in one network never add up to the whole network. Each
// sweep there first checks the netblock's earlier sweeps (recheck): refunds
// for hosts found, and removal of the dead addresses stored for nothing.
// What the budget cannot cover now waits for refunds and is swept later,
// from the budget's watcher (request, serveWaiting). The host itself is
// recorded at no cost and judged with the swept addresses (locate).
func BudgetedSweep(e *et.Event, addr *oamnet.IPAddress, src *et.Source, size int, callback SweepCallback) {
	cidr, ok := ScopeNetblock(e.Session, addr.Address)
	if !ok {
		IPAddressSweep(e, addr, src, size, callback)
		return
	}

	b := SweepBudgetFor(e.Session)
	b.Seed(cidr, SweepSeedWindow)
	b.watch()
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	b.recheck(ctx, e.Session.DB(), sweepWorkOf(e.Session), cidr, e.Session.StartTime(), time.Now())
	cancel()

	b.request(cidr, &sweepRequest{e: e, addr: addr, src: src, size: size, callback: callback})
}

// removed reports whether addr was removed from cidr as dead.
func (b *SweepBudget) removed(cidr, addr string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.nb[cidr]
	return ok && e.gone[addr]
}
