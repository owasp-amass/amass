// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamnet "github.com/owasp-amass/open-asset-model/network"
)

// fakeSweepDB stores every address, links each its reverse DNS alias,
// gives the addresses in forward a forward DNS name, and those in placed a
// geolocation.
type fakeSweepDB struct{ forward, placed map[string]bool }

func (f *fakeSweepDB) FindEntitiesByContent(_ context.Context, _ oam.AssetType, _ time.Time, _ int,
	filters dbt.ContentFilters) ([]*dbt.Entity, error) {
	s, _ := filters["address"].(string)
	return []*dbt.Entity{{ID: s}}, nil
}

func (f *fakeSweepDB) IncomingEdges(_ context.Context, entity *dbt.Entity, _ time.Time,
	_ ...string) ([]*dbt.Edge, error) {
	if f.forward[entity.ID] {
		return []*dbt.Edge{{Relation: &oamgen.SimpleRelation{Name: "dns_record"}}}, nil
	}
	return nil, nil
}

func (f *fakeSweepDB) OutgoingEdges(_ context.Context, entity *dbt.Entity, _ time.Time,
	_ ...string) ([]*dbt.Edge, error) {
	out := []*dbt.Edge{{Relation: &oamgen.SimpleRelation{Name: "ptr_record"}}}
	if f.placed[entity.ID] {
		out = append(out, &dbt.Edge{Relation: &oamgen.SimpleRelation{Name: "geolocation"}})
	}
	return out, nil
}

func (f *fakeSweepDB) FindEntityById(context.Context, string) (*dbt.Entity, error) {
	return nil, errors.New("not found")
}

func (f *fakeSweepDB) FindEntityTags(context.Context, *dbt.Entity, time.Time, ...string) ([]*dbt.EntityTag, error) {
	return nil, nil
}

func (f *fakeSweepDB) DeleteEntity(context.Context, string) error { return nil }

// workOn is a session's work in which every entity is in the backlog and
// only the listed ones' work is finished.
type workOn map[string]bool

func (w workOn) Has(*dbt.Entity) bool { return true }

func (w workOn) Finished(ids ...string) map[string]bool {
	out := map[string]bool{}
	for _, id := range ids {
		if w[id] {
			out[id] = true
		}
	}
	return out
}

// reverseZone ends the reverse DNS name of an address of 198.51.100.0/24.
const reverseZone = ".100.51.198.in-addr.arpa"

// storeSwept stores an address of 198.51.100.0/24 as the sweep leaves one:
// in its netblock nb, with its reverse DNS alias. It returns both.
func storeSwept(t *testing.T, sess *plugintest.Session, nb *dbt.Entity, last string) (*dbt.Entity, *dbt.Entity) {
	t.Helper()

	ip := sess.Asset(t, &oamnet.IPAddress{Address: netip.MustParseAddr("198.51.100." + last), Type: "IPv4"})
	alias := sess.Asset(t, &oamdns.FQDN{Name: last + reverseZone})
	sess.Edge(t, nb, &oamgen.SimpleRelation{Name: "contains"}, ip)
	sess.Edge(t, ip, &oamgen.SimpleRelation{Name: "ptr_record"}, alias)
	return ip, alias
}

func TestSweepBudgetSpend(t *testing.T) {
	b := SweepBudgetFor(plugintest.NewSession(t))

	const cidr = "198.51.100.0/24"
	// Unseeded netblock grants nothing.
	if got := b.TrySpend(cidr, 10); got != 0 {
		t.Fatalf("unseeded TrySpend = %d, want 0", got)
	}

	b.Seed(cidr, 64)
	// Seeding again must not reset an already-tracked netblock.
	b.Seed(cidr, 1000)

	if got := b.TrySpend(cidr, 50); got != 50 {
		t.Fatalf("TrySpend(50) = %d, want 50", got)
	}
	if got := b.TrySpend(cidr, 50); got != 14 {
		t.Fatalf("TrySpend(50) with 14 left = %d, want 14 (clamped to remaining)", got)
	}
	if got := b.TrySpend(cidr, 50); got != 0 {
		t.Fatalf("TrySpend on exhausted budget = %d, want 0", got)
	}
	if got := b.TrySpend(cidr, 0); got != 0 {
		t.Fatalf("TrySpend(0) = %d, want 0", got)
	}
}

// Addresses a forward DNS name resolves to refund the budget once each; one
// that only answers reverse DNS refunds nothing, and is dead once its work
// was finished and it had the settle time to show a hit.
func TestSweepBudgetRefund(t *testing.T) {
	b := SweepBudgetFor(plugintest.NewSession(t))

	const cidr = "198.51.100.0/24"
	b.Seed(cidr, 64)
	if got := b.TrySpend(cidr, 64); got != 64 {
		t.Fatalf("TrySpend(64) = %d, want 64", got)
	}

	b.RecordSwept(cidr, "198.51.100.1")
	b.RecordSwept(cidr, "198.51.100.2")
	b.RecordSwept(cidr, "198.51.100.3")
	// An address outside any tracked netblock is ignored.
	b.RecordSwept("203.0.113.0/24", "203.0.113.1")

	db := &fakeSweepDB{forward: map[string]bool{"198.51.100.1": true, "198.51.100.3": true}}
	work := workOn{"198.51.100.2": true}
	now := time.Now()
	if !b.recheck(context.Background(), db, work, cidr, time.Time{}, now) {
		t.Fatal("two hits refunded nothing")
	}
	if got := b.TrySpend(cidr, 1_000); got != 2*sweepRefundPerHit {
		t.Fatalf("after 2 hits TrySpend = %d, want %d", got, 2*sweepRefundPerHit)
	}

	// Checks come at most once per sweepRecheckEvery, never credit a hit
	// twice, and settle the reverse-DNS-only address as dead.
	if b.recheck(context.Background(), db, work, cidr, time.Time{}, now.Add(time.Second)) {
		t.Error("a recheck ran again before sweepRecheckEvery")
	}
	if b.recheck(context.Background(), db, work, cidr, time.Time{}, now.Add(sweepSettle)) {
		t.Error("the same hits were credited twice")
	}
	if n := len(b.nb[cidr].pending); n != 0 {
		t.Errorf("%d addresses still pending after the settle time", n)
	}
}

// An address is judged only once the session has finished its own work on
// it: one still waiting for its handlers is not dead however long it waits,
// and a hit that shows after the wait still refunds the budget.
func TestSweepWaitsForTheAddressesWork(t *testing.T) {
	b := SweepBudgetFor(plugintest.NewSession(t))

	const cidr = "198.51.100.0/24"
	b.Seed(cidr, 64)
	_ = b.TrySpend(cidr, 64)
	b.RecordSwept(cidr, "198.51.100.1")
	b.RecordSwept(cidr, "198.51.100.2")

	db := &fakeSweepDB{forward: map[string]bool{}}
	work := workOn{}
	ctx, now := context.Background(), time.Now()
	b.recheck(ctx, db, work, cidr, time.Time{}, now)
	now = now.Add(time.Hour)
	if b.recheck(ctx, db, work, cidr, time.Time{}, now) {
		t.Error("refunded without a hit")
	}
	if n, d := len(b.nb[cidr].pending), len(b.nb[cidr].dead); n != 2 || d != 0 {
		t.Fatalf("%d pending and %d dead after an hour in the queue, want 2 and 0", n, d)
	}

	// The late hit refunds. The other address is dead only after its work
	// was finished and it then had the settle time.
	db.forward["198.51.100.1"] = true
	work["198.51.100.2"] = true
	now = now.Add(time.Minute)
	if !b.recheck(ctx, db, work, cidr, time.Time{}, now) {
		t.Error("a hit after the wait refunded nothing")
	}
	if _, dead := b.nb[cidr].dead["198.51.100.2"]; dead {
		t.Error("an address was dead as soon as its work was finished")
	}
	b.recheck(ctx, db, work, cidr, time.Time{}, now.Add(sweepSettle))
	if _, dead := b.nb[cidr].dead["198.51.100.2"]; !dead {
		t.Error("an examined address without a hit is not dead after the settle time")
	}
}

func TestSweepBudgetCaps(t *testing.T) {
	b := SweepBudgetFor(plugintest.NewSession(t))

	const cidr = "198.51.100.0/24"
	b.Seed(cidr, 10)
	_ = b.TrySpend(cidr, 10)

	forward := map[string]bool{}
	for i := 0; i < 200; i++ {
		addr := fmt.Sprintf("198.51.100.%d", i)
		b.RecordSwept(cidr, addr)
		forward[addr] = true
	}
	b.recheck(context.Background(), &fakeSweepDB{forward: forward}, nil, cidr, time.Time{}, time.Now())
	if got := b.TrySpend(cidr, 1_000_000); got != sweepBudgetCeiling-10 {
		t.Fatalf("TrySpend = %d, want the ceiling less what was swept, %d", got, sweepBudgetCeiling-10)
	}

	// however much is refunded, a netblock is swept for at most
	// sweepNetblockMax addresses
	b.nb[cidr].remaining = sweepBudgetCeiling
	if got := b.TrySpend(cidr, 1_000_000); got != 0 {
		t.Errorf("TrySpend past sweepNetblockMax = %d, want 0", got)
	}
}

// A sweep in a netblock the scope holds spends its budget; elsewhere it
// sweeps what was asked.
func TestBudgetedSweep(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.Scope().AddCIDR("198.51.100.0/24")
	sess.Scope().AddCIDR("198.51.100.0/25")

	if cidr, ok := ScopeNetblock(sess, netip.MustParseAddr("198.51.100.10")); !ok || cidr != "198.51.100.0/25" {
		t.Errorf("ScopeNetblock = %q, %v, want the most specific netblock", cidr, ok)
	}

	sweep := func(addr string, size int) int {
		n := 0
		e := &et.Event{Session: sess}
		ip := &oamnet.IPAddress{Address: netip.MustParseAddr(addr), Type: "IPv4"}
		BudgetedSweep(e, ip, &et.Source{Name: "test"}, size, func(*et.Event, *oamnet.IPAddress, *et.Source) { n++ })
		return n
	}

	if n := sweep("198.51.100.10", 100); n > SweepSeedWindow+1 {
		t.Errorf("the first sweep in the netblock covered %d addresses, want at most its budget", n)
	}
	if n := sweep("198.51.100.20", 100); n != 0 {
		t.Errorf("a sweep with the budget spent and no hits covered %d addresses", n)
	}
	if n := sweep("203.0.113.10", 20); n < 20 {
		t.Errorf("a sweep outside the scope's netblocks covered %d addresses, want 20", n)
	}
}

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

// Where a geolocation source places a swept address says no more of a host
// than its reverse DNS record does: neither is a hit, for the budget or for
// the removal of the dead addresses, and any other relation is.
func TestSweepHitsIgnoreGeolocation(t *testing.T) {
	for label, want := range map[string]bool{"ptr_record": true, "geolocation": true, "port": false,
		"dns_record": false} {
		if got := saysNoHost(&oamgen.SimpleRelation{Name: label}); got != want {
			t.Errorf("saysNoHost(%s) = %v, want %v", label, got, want)
		}
	}
	if saysNoHost(nil) {
		t.Error("a relation that cannot be read says no host is there")
	}

	const placed = "198.51.100.9"
	db := &fakeSweepDB{placed: map[string]bool{placed: true}}
	if sweepConfirmed(context.Background(), db, &dbt.Entity{ID: placed}) {
		t.Error("a swept address with only its reverse DNS record and a geolocation is a hit")
	}
	db.forward = map[string]bool{placed: true}
	if !sweepConfirmed(context.Background(), db, &dbt.Entity{ID: placed}) {
		t.Error("a swept address with a forward DNS name is not a hit")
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

// A dead address the session stored, with its unanswered reverse DNS alias,
// is removed; one with a PTR answer, or stored before the session, is kept.
func TestPruneDead(t *testing.T) {
	sess := plugintest.NewSession(t)
	ctx := context.Background()
	since := time.Now().Add(-time.Minute)
	later := time.Now().Add(sweepPruneQuiet + time.Minute)

	nb := sess.Asset(t, &oamnet.Netblock{CIDR: netip.MustParsePrefix("198.51.100.0/24"), Type: "IPv4"})
	prune := func(addr string, from time.Time) pruneResult {
		return pruneDead(ctx, sess.DB(), sess.Backlog(), sess.ID(), addr, from, later)
	}

	dead, deadAlias := storeSwept(t, sess, nb, "7")
	if did := prune("198.51.100.7", time.Now().Add(time.Hour)); did != pruneKept {
		t.Errorf("an address stored before the session: result %d, want it kept", did)
	}
	if did := prune("198.51.100.7", since); did != pruneRemoved {
		t.Fatalf("the dead address: result %d, want it removed", did)
	}
	for _, id := range []string{dead.ID, deadAlias.ID} {
		if _, err := sess.DB().FindEntityById(ctx, id); err == nil {
			t.Errorf("%s is still stored", id)
		}
	}
	if _, err := sess.DB().FindEntityById(ctx, nb.ID); err != nil {
		t.Error("the netblock was removed")
	}

	_, answered := storeSwept(t, sess, nb, "8")
	host := sess.Asset(t, &oamdns.FQDN{Name: "host.owasp.org"})
	sess.Edge(t, answered, &oamdns.BasicDNSRelation{Name: "dns_record", Header: oamdns.RRHeader{RRType: 12}}, host)
	if did := prune("198.51.100.8", since); did != pruneKept {
		t.Errorf("an address with a PTR answer: result %d, want it kept", did)
	}
}

// A dead address is not removed while the session still has work to do on
// it or on its reverse DNS alias: a handler yet to run would look into an
// asset that is gone.
func TestPruneDeadWaitsForWork(t *testing.T) {
	sess := plugintest.NewSession(t)
	ctx := context.Background()
	since := time.Now().Add(-time.Minute)
	later := time.Now().Add(sweepPruneQuiet + time.Minute)

	nb := sess.Asset(t, &oamnet.Netblock{CIDR: netip.MustParsePrefix("198.51.100.0/24"), Type: "IPv4"})
	ip, alias := storeSwept(t, sess, nb, "7")
	for _, ent := range []*dbt.Entity{ip, alias} {
		if err := sess.Backlog().Enqueue(ent); err != nil {
			t.Fatal(err)
		}
	}

	prune := func() pruneResult {
		return pruneDead(ctx, sess.DB(), sess.Backlog(), sess.ID(), "198.51.100.7", since, later)
	}
	if did := prune(); did != pruneWaits {
		t.Fatalf("with the address's work to do: result %d, want it to wait", did)
	}
	sess.FinishWork(ip.ID)
	if did := prune(); did != pruneWaits {
		t.Fatalf("with the alias's work to do: result %d, want it to wait", did)
	}
	for _, id := range []string{ip.ID, alias.ID} {
		if _, err := sess.DB().FindEntityById(ctx, id); err != nil {
			t.Fatalf("%s was removed while work waited", id)
		}
	}
	sess.FinishWork(alias.ID)
	if did := prune(); did != pruneRemoved {
		t.Errorf("with the work finished: result %d, want it removed", did)
	}
}

// Once the session's other work is done, every swept address that showed
// no hit is removed whatever its age, and is not swept again.
func TestSweepBudgetFinish(t *testing.T) {
	sess := plugintest.NewSession(t)
	ctx := context.Background()
	b := SweepBudgetFor(sess)

	const cidr = "198.51.100.0/24"
	b.Seed(cidr, 64)
	nb := sess.Asset(t, &oamnet.Netblock{CIDR: netip.MustParsePrefix(cidr), Type: "IPv4"})
	ip := sess.Asset(t, &oamnet.IPAddress{Address: netip.MustParseAddr("198.51.100.9"), Type: "IPv4"})
	sess.Edge(t, nb, &oamgen.SimpleRelation{Name: "contains"}, ip)
	b.RecordSwept(cidr, "198.51.100.9")

	if !SessionDrained(sess.Stats()) {
		t.Fatal("a session with no work is not drained")
	}
	b.finish(ctx, sess.DB(), sess.Backlog(), time.Now().Add(-time.Minute), time.Now())
	if _, err := sess.DB().FindEntityById(ctx, ip.ID); err == nil {
		t.Error("the dead address swept just now was kept at the end of the session")
	}
	if !b.removed(cidr, "198.51.100.9") {
		t.Error("the removed address may be swept again")
	}
}
