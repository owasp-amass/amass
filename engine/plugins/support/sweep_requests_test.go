// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oamnet "github.com/owasp-amass/open-asset-model/network"
)

// The budget is spent only on addresses no earlier sweep reached, nearest
// the host first, and never on the host itself. A request the budget does
// not cover waits, once for a neighborhood, and the waiting requests take
// turns of one refund's worth, oldest first, as refunds arrive. What became
// of them is logged.
func TestSweepRequestsWaitForTheBudget(t *testing.T) {
	sess := plugintest.NewSession(t)
	var out bytes.Buffer
	sess.SetLog(slog.New(slog.NewJSONHandler(&out, nil)))
	const cidr = "198.51.100.0/24"
	sess.Scope().AddCIDR(cidr)
	b := SweepBudgetFor(sess)

	swept := map[string][]string{}
	ask := func(addr string, size int) {
		e := &et.Event{Session: sess}
		ip := &oamnet.IPAddress{Address: netip.MustParseAddr(addr), Type: "IPv4"}
		BudgetedSweep(e, ip, &et.Source{Name: "test"}, size, func(_ *et.Event, a *oamnet.IPAddress, _ *et.Source) {
			swept[addr] = append(swept[addr], a.Address.String())
		})
	}
	refund := func(n int) {
		b.mu.Lock()
		b.nb[cidr].remaining += n
		b.mu.Unlock()
	}
	const wide, near = "198.51.100.100", "198.51.100.110"

	// The seed covers the nearest addresses of the first request, not
	// the host itself, and the rest of it waits.
	ask(wide, 250)
	if got := swept[wide]; len(got) != SweepSeedWindow || got[0] != "198.51.100.101" || slices.Contains(got, wide) ||
		!slices.Contains(got, "198.51.100.132") || slices.Contains(got, "198.51.100.133") {
		t.Fatalf("the seed swept %d addresses, first %v, want the %d nearest the host and not the host", len(got),
			got[:1], SweepSeedWindow)
	}

	// A request made while another waits goes behind it, and a second one
	// for the same neighborhood only widens the first.
	ask(near, 20)
	ask(near, 40)
	if len(swept[near]) != 0 || len(b.nb[cidr].waiting) != 2 || b.nb[cidr].queued[near].size != 40 {
		t.Fatalf("swept %d addresses near %s with %d requests waiting, want none and 2, the second 40 wide",
			len(swept[near]), near, len(b.nb[cidr].waiting))
	}
	if b.serveWaiting(false) {
		t.Error("a waiting request swept without a refund")
	}

	// With 100 to spend the oldest request takes a turn of 64 and goes
	// behind the other, whose neighborhood the first has swept already:
	// it is covered at no cost, and the first takes the 36 left.
	refund(100)
	if !b.serveWaiting(false) {
		t.Fatal("a refund swept nothing")
	}
	if len(swept[wide]) != SweepSeedWindow+100 || len(swept[near]) != 0 || len(b.nb[cidr].waiting) != 1 {
		t.Errorf("after a refund of 100: %d addresses swept for the first request, %d for the second, %d waiting",
			len(swept[wide]), len(swept[near]), len(b.nb[cidr].waiting))
	}

	// The first request is covered once the budget reaches all 250
	// addresses around its host, each swept once.
	refund(1000)
	b.serveWaiting(false)
	once := map[string]bool{}
	for _, a := range swept[wide] {
		once[a] = true
	}
	if len(swept[wide]) != 250 || len(once) != 250 || len(b.nb[cidr].waiting) != 0 {
		t.Errorf("%d addresses swept for the first request, %d of them different, %d waiting, want 250, 250, 0",
			len(swept[wide]), len(once), len(b.nb[cidr].waiting))
	}
	if left := b.nb[cidr].remaining; left != 1100+SweepSeedWindow-250 {
		t.Errorf("%d of the budget is left, want only the 250 new addresses charged", left)
	}

	b.logRequests()
	for _, want := range []string{`"msg":"neighborhood sweeps"`, `"netblock":"198.51.100.0/24"`, `"requests":3`,
		`"covered_at_once":0`, `"waited":2`, `"covered_after_waiting":2`, `"left_waiting":0`, `"addresses":250`,
		`"already_swept":`, `"hosts_confirmed":0`, `"hosts_unconfirmed":2`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the log lacks %s: %s", want, out.String())
		}
	}
}

// The host a request is around costs nothing and is judged as a swept
// address is. With the budget spent, a request around a host that has only
// its reverse DNS name waits and earns nothing; one around a host with a
// forward DNS name earns the refund that gives the oldest request waiting
// its turn. A host an earlier sweep found dead is judged again.
func TestSweepRequestHostIsJudged(t *testing.T) {
	const cidr = "198.51.100.0/24"
	const reverseOnly, named, late = "198.51.100.200", "198.51.100.50", "198.51.100.120"
	b := &SweepBudget{nb: map[string]*nbBudget{}}
	b.Seed(cidr, SweepSeedWindow)
	if got := b.TrySpend(cidr, SweepSeedWindow); got != SweepSeedWindow {
		t.Fatalf("spent %d of the seed, want all of it", got)
	}
	e := b.nb[cidr]

	swept := map[string]int{}
	ask := func(addr string) {
		ip := &oamnet.IPAddress{Address: netip.MustParseAddr(addr), Type: "IPv4"}
		b.request(cidr, &sweepRequest{e: &et.Event{}, addr: ip, src: &et.Source{Name: "test"}, size: 20,
			callback: func(*et.Event, *oamnet.IPAddress, *et.Source) { swept[addr]++ }})
	}
	db := &fakeSweepDB{forward: map[string]bool{named: true}}
	now := time.Now()
	check := func() bool {
		now = now.Add(sweepRecheckEvery)
		return b.recheck(context.Background(), db, workOn{}, cidr, time.Time{}, now)
	}

	ask(reverseOnly)
	if _, pending := e.pending[reverseOnly]; !pending || e.remaining != 0 || len(e.waiting) != 1 {
		t.Fatalf("the host of a request: pending %v, budget %d, %d waiting, want it recorded at no cost and waiting",
			pending, e.remaining, len(e.waiting))
	}
	if check() || e.remaining != 0 {
		t.Errorf("a host with only its reverse DNS name earned a refund: budget %d", e.remaining)
	}

	ask(named)
	if !check() || e.remaining != sweepRefundPerHit || !e.hit[named] {
		t.Fatalf("a host with a forward DNS name earned no refund: budget %d", e.remaining)
	}
	// the refund is the oldest waiting request's turn: its 20 neighbors
	// are swept, never the host
	for r := b.head(cidr); r != nil; r = b.head(cidr) {
		_, covered := b.sweep(cidr, r, sweepTurn)
		b.turnOver(cidr, r, covered)
	}
	if swept[reverseOnly] != 20 || swept[named] != 20 || len(e.waiting) != 0 {
		t.Errorf("after the refund: %d addresses swept around the first host and %d around the second, %d waiting, "+
			"want 20, 20 and none", swept[reverseOnly], swept[named], len(e.waiting))
	}
	if confirmed, unconfirmed := e.hosts(); confirmed != 1 || unconfirmed != 1 {
		t.Errorf("hosts confirmed %d and unconfirmed %d, want 1 and 1", confirmed, unconfirmed)
	}

	// an address an earlier sweep found dead and removed is located
	// later; what is left of the budget covers its neighbors at once
	e.done[late], e.gone[late] = true, true
	db.forward[late] = true
	ask(late)
	if swept[late] != 20 {
		t.Errorf("%d addresses swept around the third host, want its 20 neighbors", swept[late])
	}
	before := e.remaining
	if !check() || e.remaining != before+sweepRefundPerHit || e.gone[late] {
		t.Errorf("a host located after it was found dead earned no refund: budget %d, was %d", e.remaining, before)
	}
	// a request around a host that has earned its refund earns no second
	ask(named)
	if check() {
		t.Error("a host earned its refund twice")
	}
}
