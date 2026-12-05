// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	oamnet "github.com/owasp-amass/open-asset-model/network"
)

// A sweep around a host in a netblock the scope holds is a request to that
// netblock's budget, and the budget is spent on addresses, one for each
// address the netblock's sweeps had not reached yet: the sweeps around
// neighboring hosts overlap, and an address already swept costs nothing and
// is passed over. A sweep walks outward from its host, so the nearest
// addresses are swept first.
//
// A request made while the budget is empty used to be dropped: the host's
// neighborhood was never swept, however many refunds came afterwards. The
// refunds come only as the addresses of earlier sweeps are looked into, and
// the requests come as fast as addresses are handled, so the faster the
// session, the more requests met an empty budget. A request the budget
// cannot cover now waits instead. The budget's watcher serves the waiting
// requests in turns, oldest first, as refunds arrive (serveWaiting): each
// sweeps up to sweepTurn new addresses and then goes behind the others
// until its neighborhood is covered, so every host has its nearest
// neighbors swept before any has all of them.
//
// The host a request is around is not swept: it is stored already, and
// nothing is looked up for it. It used to be the first address its request
// paid for, and was judged for a refund only once paid for, so with the
// budget empty the requests around real hosts waited on a refund that only
// their own hosts could earn. The host is now recorded when the request is
// made, at no cost, and judged as a swept address is (locate).

const (
	// maxSweepWaiting bounds the requests one netblock keeps waiting; a
	// request that comes when it is full is dropped and counted.
	maxSweepWaiting = 1024
	// sweepTurn is how many new addresses a waiting request sweeps before
	// it goes behind the others: what one hit refunds.
	sweepTurn = sweepRefundPerHit
	// maxSweepCenters bounds the hosts of requests one netblock records;
	// the host of a request that comes when it is full is not judged.
	maxSweepCenters = 1 << 16
)

// sweepRequest is a sweep of the size addresses around addr, asked for by
// the handler of e, with what it passes to each address swept.
type sweepRequest struct {
	e        *et.Event
	addr     *oamnet.IPAddress
	src      *et.Source
	size     int
	callback SweepCallback
}

// sweepCounts counts a netblock's sweep requests: asked, covered when they
// were made, kept waiting, covered after waiting, and dropped because too
// many waited or the netblock was swept to its limit; hits are the swept
// addresses that earned a refund, and passed the addresses sweeps passed
// over, at no cost, because an earlier sweep had reached them.
type sweepCounts struct {
	asked, atOnce, waited, late, dropped, hits, passed int
}

// The answers of claim.
const (
	// claimNew: the address is this sweep's, and was paid for
	claimNew = iota
	// claimHad: an earlier sweep reached the address
	claimHad
	// claimNone: the address is new and there is nothing to pay with
	claimNone
)

// request makes a sweep request: at once when nothing waits and the budget
// covers it, otherwise it waits, behind the requests already waiting, for
// what the budget did not cover.
func (b *SweepBudget) request(cidr string, r *sweepRequest) {
	b.mu.Lock()
	e, ok := b.nb[cidr]
	if !ok {
		b.mu.Unlock()
		return
	}
	e.counts.asked++
	e.locate(r.addr.Address.String())
	if len(e.waiting) > 0 {
		e.wait(r)
		b.mu.Unlock()
		return
	}
	b.mu.Unlock()

	// nothing waits, so the request takes no turns: all the budget has
	_, covered := b.sweep(cidr, r, sweepNetblockMax)

	b.mu.Lock()
	defer b.mu.Unlock()
	if covered {
		e.counts.atOnce++
	} else {
		e.wait(r)
	}
}

// locate records the host a sweep request is around, at no cost, to be
// judged as a swept address is (recheck): one with a forward DNS name or a
// service earns a refund, which gives the requests waiting a turn, and one
// with only its reverse DNS name earns nothing. A host that is being judged
// or has earned its refund is left as it is. One an earlier sweep found
// dead is judged again: a request around it says something has located it
// since. The caller holds the budget's lock.
func (e *nbBudget) locate(center string) {
	if !e.centers[center] {
		if len(e.centers) >= maxSweepCenters {
			return
		}
		e.centers[center] = true
	}
	if _, pending := e.pending[center]; pending || e.hit[center] {
		return
	}

	delete(e.done, center)
	delete(e.dead, center)
	delete(e.gone, center)
	e.pending[center] = time.Now()
}

// hosts counts the hosts the netblock's requests were around: those
// confirmed to host a real asset, and the others. The caller holds the
// budget's lock.
func (e *nbBudget) hosts() (confirmed, unconfirmed int) {
	for center := range e.centers {
		if e.hit[center] {
			confirmed++
		} else {
			unconfirmed++
		}
	}
	return confirmed, unconfirmed
}

// wait puts a request behind those waiting. A neighborhood waits once: a
// request around an address that already waits only widens the one waiting.
// The caller holds the budget's lock.
func (e *nbBudget) wait(r *sweepRequest) {
	center := r.addr.Address.String()
	switch q := e.queued[center]; {
	case q != nil:
		q.size = max(q.size, r.size)
	case len(e.waiting) >= maxSweepWaiting:
		e.counts.dropped++
	default:
		e.queued[center] = r
		e.waiting = append(e.waiting, r)
		e.counts.waited++
	}
}

// claim settles one address of a sweep: an address an earlier sweep of the
// netblock reached is passed over, and a new one is paid for from the
// budget, when pay allows and the budget has it, and recorded for the
// refunds.
func (b *SweepBudget) claim(cidr, addr string, pay bool) int {
	b.mu.Lock()
	defer b.mu.Unlock()

	e, ok := b.nb[cidr]
	if !ok {
		return claimNone
	}
	if _, pending := e.pending[addr]; pending || e.done[addr] || e.gone[addr] {
		e.counts.passed++
		return claimHad
	}
	if !pay || e.spend(1) == 0 {
		return claimNone
	}
	e.pending[addr] = time.Now()
	return claimNew
}

// sweep sweeps the addresses of a request that no earlier sweep reached,
// nearest the host first, at most most of them and as far as the budget
// goes. The host itself is not swept (locate). It returns how many it
// swept and whether the request is covered: no address of its neighborhood
// is left to sweep.
func (b *SweepBudget) sweep(cidr string, r *sweepRequest, most int) (int, bool) {
	swept := 0
	for _, a := range nearestFirst(sweepWindow(r.addr, r.size), r.addr.Address) {
		if a.Address == r.addr.Address {
			continue
		}
		switch b.claim(cidr, a.Address.String(), swept < most) {
		case claimNone:
			return swept, false
		case claimNew:
			swept++
			r.callback(r.e, a, r.src)
		}
	}
	return swept, true
}

// nearestFirst returns the addresses of a sweep's window, which are in
// order, with center first and the others by their distance from it.
func nearestFirst(window []*oamnet.IPAddress, center netip.Addr) []*oamnet.IPAddress {
	i := slices.IndexFunc(window, func(a *oamnet.IPAddress) bool { return a.Address == center })
	if i < 0 {
		return window
	}

	out := make([]*oamnet.IPAddress, 0, len(window))
	out = append(out, window[i])
	for d := 1; i-d >= 0 || i+d < len(window); d++ {
		if i+d < len(window) {
			out = append(out, window[i+d])
		}
		if i-d >= 0 {
			out = append(out, window[i-d])
		}
	}
	return out
}

// head returns the netblock's oldest waiting request when the budget has
// something for it. A netblock swept to its limit drops what waits: it can
// never be served.
func (b *SweepBudget) head(cidr string) *sweepRequest {
	b.mu.Lock()
	defer b.mu.Unlock()

	e, ok := b.nb[cidr]
	if !ok || len(e.waiting) == 0 {
		return nil
	}
	if e.granted >= sweepNetblockMax {
		e.counts.dropped += len(e.waiting)
		e.waiting, e.queued = nil, map[string]*sweepRequest{}
		return nil
	}
	if e.remaining <= 0 {
		return nil
	}
	return e.waiting[0]
}

// turnOver ends a waiting request's turn: one that is covered leaves, and
// any other goes behind the requests waiting.
func (b *SweepBudget) turnOver(cidr string, r *sweepRequest, covered bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	e, ok := b.nb[cidr]
	if !ok {
		return
	}
	e.waiting = slices.DeleteFunc(e.waiting, func(w *sweepRequest) bool { return w == r })
	if covered {
		delete(e.queued, r.addr.Address.String())
		e.counts.late++
		return
	}
	e.waiting = append(e.waiting, r)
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
// (recheck) and gives the requests their turns, oldest first, while the
// budget has something. It reports whether it swept anything. With now set,
// the hits are counted whenever they were last counted: the session's other
// work is done, so nothing else will ask, and this is the last chance to
// use a refund.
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
		b.recheck(ctx, sess.DB(), sweepWorkOf(sess), cidr, sess.StartTime(), time.Now())
		cancel()

		for !sess.Done() {
			r := b.head(cidr)
			if r == nil {
				break
			}
			swept, covered := b.sweep(cidr, r, sweepTurn)
			b.turnOver(cidr, r, covered)
			served = served || swept > 0
		}
	}
	return served
}

// logRequests writes one line for each netblock the session swept: its
// requests and how they were served, the addresses swept and those passed
// over as already swept, the refunds earned, and how many of the hosts the
// requests were around were confirmed to host a real asset and how many
// were not. Requests left waiting had no budget to the end.
func (b *SweepBudget) logRequests() {
	if b.sess == nil {
		return
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	for cidr, e := range b.nb {
		c := e.counts
		confirmed, unconfirmed := e.hosts()
		b.sess.Log().Info("neighborhood sweeps", "netblock", cidr, "requests", c.asked,
			"covered_at_once", c.atOnce, "waited", c.waited, "covered_after_waiting", c.late,
			"left_waiting", len(e.waiting), "dropped", c.dropped, "addresses", e.granted,
			"already_swept", c.passed, "refunds", c.hits, "hosts_confirmed", confirmed,
			"hosts_unconfirmed", unconfirmed, slog.Group("plugin", "name", "Sweep-Budget"))
	}
}
