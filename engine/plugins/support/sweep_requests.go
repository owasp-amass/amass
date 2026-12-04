// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"log/slog"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	oamnet "github.com/owasp-amass/open-asset-model/network"
)

// A sweep around a host in a netblock the scope holds is a request to that
// netblock's budget. A request made while the budget is empty used to be
// dropped: the host's neighborhood was never swept, however many refunds
// came afterwards. The refunds come only as the addresses of earlier sweeps
// are looked into, and the requests come as fast as addresses are handled,
// so the faster the session, the more requests met an empty budget. A
// request the budget cannot serve now waits instead, and is served, oldest
// first, when refunds arrive (serveWaiting, from the budget's watcher).

// maxSweepWaiting bounds the requests one netblock keeps waiting; a request
// that comes when it is full is dropped and counted.
const maxSweepWaiting = 1024

// sweepRequest is a sweep of size addresses around addr, asked for by the
// handler of e, with what it passes to each address swept.
type sweepRequest struct {
	e        *et.Event
	addr     *oamnet.IPAddress
	src      *et.Source
	size     int
	callback SweepCallback
}

// sweepCounts counts a netblock's sweep requests: asked, served when they
// were made, kept waiting, served after waiting, and dropped because too
// many waited; hits are the swept addresses that earned a refund.
type sweepCounts struct {
	asked, atOnce, waited, late, dropped, hits int
}

// request serves a sweep request from the netblock's budget when it can be
// served now, and keeps it waiting otherwise, behind those already waiting:
// the budget is spent in the order the requests were made. It returns how
// many addresses the request may sweep now.
func (b *SweepBudget) request(cidr string, r sweepRequest) int {
	b.mu.Lock()
	defer b.mu.Unlock()

	e, ok := b.nb[cidr]
	if !ok {
		return 0
	}
	e.counts.asked++

	if len(e.waiting) == 0 {
		if grant := e.spend(r.size); grant > 0 {
			e.counts.atOnce++
			return grant
		}
	}

	center := r.addr.Address.String()
	switch {
	case e.queued[center]:
		// the same neighborhood is waiting already
	case len(e.waiting) >= maxSweepWaiting:
		e.counts.dropped++
	default:
		e.queued[center] = true
		e.waiting = append(e.waiting, r)
		e.counts.waited++
	}
	return 0
}

// nextWaiting takes the netblock's oldest waiting request when the budget
// grants it something, and returns it with how many addresses it may sweep.
// A netblock swept to its limit drops what waits: it can never be served.
func (b *SweepBudget) nextWaiting(cidr string) (sweepRequest, int) {
	b.mu.Lock()
	defer b.mu.Unlock()

	e, ok := b.nb[cidr]
	if !ok || len(e.waiting) == 0 {
		return sweepRequest{}, 0
	}
	if e.granted >= sweepNetblockMax {
		e.counts.dropped += len(e.waiting)
		e.waiting, e.queued = nil, map[string]bool{}
		return sweepRequest{}, 0
	}

	r := e.waiting[0]
	grant := e.spend(r.size)
	if grant <= 0 {
		return sweepRequest{}, 0
	}
	e.waiting = e.waiting[1:]
	delete(e.queued, r.addr.Address.String())
	e.counts.late++
	return r, grant
}

// waitingNetblocks returns the netblocks that have requests waiting.
func (b *SweepBudget) waitingNetblocks() []string {
	b.mu.Lock()
	defer b.mu.Unlock()

	var out []string
	for cidr, e := range b.nb {
		if len(e.waiting) > 0 {
			out = append(out, cidr)
		}
	}
	return out
}

// serveWaiting counts the hits of each netblock that has requests waiting
// (recheck) and serves the requests its budget now grants, oldest first. It
// reports whether it swept anything. With now set, the hits are counted
// whenever they were last counted: the session's other work is done, so
// nothing else will ask, and this is the last chance to use a refund.
func (b *SweepBudget) serveWaiting(now bool) bool {
	sess := b.sess
	if sess == nil {
		return false
	}

	served := false
	for _, cidr := range b.waitingNetblocks() {
		if now {
			b.mu.Lock()
			if e, ok := b.nb[cidr]; ok {
				e.checked = time.Time{}
			}
			b.mu.Unlock()
		}

		ctx, cancel := context.WithTimeout(sess.Ctx(), 30*time.Second)
		b.recheck(ctx, sess.DB(), sess.Backlog(), cidr, sess.StartTime(), time.Now())
		cancel()

		for !sess.Done() {
			r, granted := b.nextWaiting(cidr)
			if granted <= 0 {
				break
			}
			b.sweep(cidr, r, granted)
			served = true
		}
	}
	return served
}

// sweep sweeps the granted addresses of a request, recording each for the
// refunds; an address removed as dead was evaluated once already.
func (b *SweepBudget) sweep(cidr string, r sweepRequest, granted int) {
	IPAddressSweep(r.e, r.addr, r.src, granted, func(ev *et.Event, a *oamnet.IPAddress, s *et.Source) {
		if b.removed(cidr, a.Address.String()) {
			return
		}
		b.RecordSwept(cidr, a.Address.String())
		r.callback(ev, a, s)
	})
}

// logRequests writes one line for each netblock the session swept: its
// requests, how they were served, the addresses swept and the refunds
// earned. Requests left waiting had no budget to the end.
func (b *SweepBudget) logRequests() {
	if b.sess == nil {
		return
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	for cidr, e := range b.nb {
		c := e.counts
		b.sess.Log().Info("neighborhood sweeps", "netblock", cidr, "requests", c.asked,
			"served_at_once", c.atOnce, "waited", c.waited, "served_after_waiting", c.late,
			"left_waiting", len(e.waiting), "dropped", c.dropped, "addresses", e.granted, "refunds", c.hits,
			slog.Group("plugin", "name", "Sweep-Budget"))
	}
}
