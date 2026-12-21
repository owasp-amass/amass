// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamnet "github.com/owasp-amass/open-asset-model/network"
)

// sweepSession is an active session whose options.sweep_probes is probes
// and whose first-port checks are not paced: the handler that asks makes
// them itself.
func sweepSession(t *testing.T, probes string) *plugintest.Session {
	t.Helper()

	sess := plugintest.NewSession(t)
	// what the test stores is stored after the session started
	sess.SetStartTime(time.Now().Add(-time.Second))
	sess.Config().Active = true
	unpaced := 0
	sess.Config().Sweep = &config.SweepSettings{Probes: probes, FirstPaceMS: &unpaced}
	return sess
}

// sweepStore stores an address as a neighborhood sweep does.
func sweepStore(t *testing.T, sess *plugintest.Session, addr string) *dbt.Entity {
	t.Helper()

	ip := &oamnet.IPAddress{Address: netip.MustParseAddr(addr), Type: "IPv4"}
	ent, err := StoreSwept(context.Background(), sess, ip, &et.Source{Name: "DNS", Confidence: 100})
	if err != nil || ent == nil {
		t.Fatalf("the swept address %s was not stored: %v", addr, err)
	}
	return ent
}

// sweepAnswers replaces the dial of the first ports for the test: a
// connection to an address in answers gets the error it gives (nil: the
// connection is accepted), and to any other gets no answer. It returns
// the count of the connections attempted.
func sweepAnswers(t *testing.T, answers map[string]error) *atomic.Int64 {
	t.Helper()

	dials := new(atomic.Int64)
	old := sweepDial
	t.Cleanup(func() { sweepDial = old })
	sweepDial = func(time.Duration) amassnet.DialContext {
		return func(_ context.Context, _, address string) (net.Conn, error) {
			dials.Add(1)
			err, ok := answers[address]
			if !ok {
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
			}
			if err != nil {
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: err}
			}
			conn, other := net.Pipe()
			_ = other.Close()
			return conn, nil
		}
	}
	return dials
}

// timesQueued returns how many times the address was put in the session's
// backlog.
func timesQueued(sess *plugintest.Session, addr *dbt.Entity) int {
	n := 0
	for _, q := range sess.Enqueued() {
		if q.ID == addr.ID {
			n++
		}
	}
	return n
}

// nameAddress stores a forward DNS name of owasp.org for the address.
func nameAddress(t *testing.T, sess *plugintest.Session, label string, addr *dbt.Entity) {
	t.Helper()

	fqdn := sess.Asset(t, &oamdns.FQDN{Name: label + ".owasp.org"})
	sess.Edge(t, fqdn, &oamdns.BasicDNSRelation{Name: "dns_record", Header: oamdns.RRHeader{RRType: 1}}, addr)
}

// The sweep marks what it stores only in a run that holds back the probes
// of swept addresses: an active one whose sweep_probes is not "all".
func TestStoreSweptMarksTheAddress(t *testing.T) {
	marked := func(sess *plugintest.Session, ent *dbt.Entity) bool {
		tags, err := sess.DB().FindEntityTags(context.Background(), ent, sess.StartTime(), graph.SweptByProp)
		return err == nil && len(tags) > 0
	}

	sess := sweepSession(t, config.SweepProbesLikely)
	if !marked(sess, sweepStore(t, sess, "198.51.100.1")) {
		t.Error("a swept address is not marked in a run that holds probes back")
	}

	all := sweepSession(t, config.SweepProbesAll)
	if marked(all, sweepStore(t, all, "198.51.100.1")) {
		t.Error(`a swept address is marked with sweep_probes "all"`)
	}

	passive := sweepSession(t, config.SweepProbesLikely)
	passive.Config().Active = false
	if marked(passive, sweepStore(t, passive, "198.51.100.1")) {
		t.Error("a swept address is marked in a passive run")
	}
}

// With "named", a swept address without a DNS name gets no probes; one a
// forward name resolves to, one whose reverse DNS lookup was answered, and
// one the sweep did not store are probed.
func TestHoldSweptProbesNamed(t *testing.T) {
	sess := sweepSession(t, config.SweepProbesNamed)
	dials := sweepAnswers(t, nil)
	held := func(ent *dbt.Entity) bool { return HoldSweptProbes(&et.Event{Session: sess, Entity: ent}) }

	if !held(sweepStore(t, sess, "198.51.100.1")) {
		t.Error("a swept address with no DNS name is probed")
	}

	forward := sweepStore(t, sess, "198.51.100.2")
	nameAddress(t, sess, "www", forward)
	if held(forward) {
		t.Error("a swept address a forward name resolves to is not probed")
	}

	ptr := &oamgen.SimpleRelation{Name: "ptr_record"}
	answered := sweepStore(t, sess, "198.51.100.3")
	alias := sess.Asset(t, &oamdns.FQDN{Name: "3" + reverseZone})
	sess.Edge(t, answered, ptr, alias)
	host := sess.Asset(t, &oamdns.FQDN{Name: "host.owasp.org"})
	sess.Edge(t, alias, &oamdns.BasicDNSRelation{Name: "dns_record", Header: oamdns.RRHeader{RRType: 12}}, host)
	if held(answered) {
		t.Error("a swept address with a PTR answer is not probed")
	}

	unanswered := sweepStore(t, sess, "198.51.100.4")
	sess.Edge(t, unanswered, ptr, sess.Asset(t, &oamdns.FQDN{Name: "4" + reverseZone}))
	if !held(unanswered) {
		t.Error("a swept address whose reverse DNS lookup had no answer is probed")
	}

	found := sess.Asset(t, &oamnet.IPAddress{Address: netip.MustParseAddr("198.51.100.5"), Type: "IPv4"})
	if held(found) {
		t.Error("an address the sweep did not store is not probed")
	}
	if n := dials.Load(); n != 0 {
		t.Errorf(`"named" connected to %d ports`, n)
	}

	// The option does nothing with "all" or in a passive run.
	for name, other := range map[string]*plugintest.Session{
		"all":     sweepSession(t, config.SweepProbesAll),
		"passive": sweepSession(t, config.SweepProbesNamed),
	} {
		ent := sweepStore(t, other, "198.51.100.1")
		other.Config().Active = name != "passive"
		if HoldSweptProbes(&et.Event{Session: other, Entity: ent}) {
			t.Errorf("probes are held back in a run that is %s", name)
		}
	}
}

// With "likely", the first ports are tried once: a swept address is probed
// when one accepts or refuses the connection, and not when none answers.
func TestHoldSweptProbesLikely(t *testing.T) {
	sess := sweepSession(t, config.SweepProbesLikely)
	refused := os.NewSyscallError("connect", syscall.ECONNREFUSED)
	dials := sweepAnswers(t, map[string]error{"198.51.100.2:22": refused, "198.51.100.3:443": nil})
	held := func(ent *dbt.Entity) bool { return HoldSweptProbes(&et.Event{Session: sess, Entity: ent}) }

	// asked twice, as by two handlers: the ports are tried once
	silent := sweepStore(t, sess, "198.51.100.1")
	first, again := held(silent), held(silent)
	if !first || !again {
		t.Error("a swept address none of whose first ports answered is probed")
	}
	if n := dials.Load(); n != int64(len(config.DefaultSweepFirstPorts)) {
		t.Errorf("connected to %d ports of the silent address, want the %d first ports once", n,
			len(config.DefaultSweepFirstPorts))
	}

	if held(sweepStore(t, sess, "198.51.100.2")) {
		t.Error("a swept address that refused a connection is not probed")
	}
	if held(sweepStore(t, sess, "198.51.100.3")) {
		t.Error("a swept address that accepted a connection is not probed")
	}

	// Only the first ports scope.ports lists are tried, and with none of
	// them listed nothing says the address is silent.
	narrow := sweepSession(t, config.SweepProbesLikely)
	narrow.Config().Scope.Ports = []int{8080}
	before := dials.Load()
	if HoldSweptProbes(&et.Event{Session: narrow, Entity: sweepStore(t, narrow, "198.51.100.1")}) {
		t.Error("probes are held back when no first port may be tried")
	}
	if n := dials.Load(); n != before {
		t.Errorf("connected to %d ports scope.ports does not list", n-before)
	}
}

// With a pace, the first ports are tried in the background, one address
// each interval: every handler is told to hold back at once, no address is
// tried twice, and one that shows a host is put back in the backlog for a
// second look, at which it is probed. Until an address's check is made the
// sweep budget does not count its work as finished.
func TestFirstPortChecksArePaced(t *testing.T) {
	sess := sweepSession(t, config.SweepProbesLikely)
	pace := 100
	sess.Config().Sweep.FirstPaceMS = &pace
	dials := sweepAnswers(t, map[string]error{"198.51.100.3:443": nil})
	held := func(ent *dbt.Entity) bool { return HoldSweptProbes(&et.Event{Session: sess, Entity: ent}) }

	first := sweepStore(t, sess, "198.51.100.1")
	second := sweepStore(t, sess, "198.51.100.2")
	alive := sweepStore(t, sess, "198.51.100.3")
	sess.FinishWork(first.ID, second.ID, alive.ID)
	start := time.Now()
	for _, ent := range []*dbt.Entity{first, second, alive} {
		// asked twice, as by two handlers
		one, other := held(ent), held(ent)
		if !one || !other {
			t.Fatalf("the handlers of %s were not told to hold back until its check", ent.Asset.Key())
		}
	}
	work := sweepWorkOf(sess)
	// the third in line is checked two intervals after the first
	if work.Finished(alive.ID)[alive.ID] {
		t.Error("the work of an address still to be checked counts as finished")
	}
	if !firstPortsWaiting(sess) || sess.Stats().Background() == 0 {
		t.Error("the checks waiting are not the session's background work")
	}

	for deadline := time.Now().Add(5 * time.Second); sess.Stats().Background() != 0; {
		if time.Now().After(deadline) {
			t.Fatal("the first-port checks were not made")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if took := time.Since(start); took < 2*time.Duration(pace)*time.Millisecond {
		t.Errorf("three addresses were checked in %v, want them %d ms apart", took, pace)
	}
	if n, want := dials.Load(), int64(3*len(config.DefaultSweepFirstPorts)); n != want {
		t.Errorf("connected %d times, want the first ports of each address once (%d)", n, want)
	}
	if firstPortsWaiting(sess) || !work.Finished(first.ID)[first.ID] {
		t.Error("the checks are made and an address's work still does not count as finished")
	}

	if n := timesQueued(sess, alive); n != 1 {
		t.Errorf("the address that showed a host was queued %d times for its second look, want once", n)
	}
	if held(alive) {
		t.Error("the address that showed a host is not probed at its second look")
	}
	if timesQueued(sess, first) != 0 || !held(first) {
		t.Error("an address that showed no host was looked at again, or is probed")
	}
}

// A swept address whose probes were held back is put back in the backlog,
// once, when a forward name is stored for it, and is then probed.
func TestLookAgainAtSwept(t *testing.T) {
	sess := sweepSession(t, config.SweepProbesNamed)
	e := &et.Event{Session: sess}

	late := sweepStore(t, sess, "198.51.100.1")
	if !HoldSweptProbes(&et.Event{Session: sess, Entity: late}) {
		t.Fatal("a swept address with no DNS name is probed")
	}
	nameAddress(t, sess, "www", late)
	LookAgainAtSwept(e, late)
	LookAgainAtSwept(e, late)
	if n := timesQueued(sess, late); n != 1 {
		t.Errorf("the address was queued %d times for its second look, want once", n)
	}
	if HoldSweptProbes(&et.Event{Session: sess, Entity: late}) {
		t.Error("the address is still not probed at its second look")
	}

	// One the sweep did not store, and one already probed in full, are
	// left alone.
	found := sess.Asset(t, &oamnet.IPAddress{Address: netip.MustParseAddr("198.51.100.2"), Type: "IPv4"})
	LookAgainAtSwept(e, found)
	probed := sweepStore(t, sess, "198.51.100.3")
	nameAddress(t, sess, "api", probed)
	if HoldSweptProbes(&et.Event{Session: sess, Entity: probed}) {
		t.Fatal("a swept address with a forward name is not probed")
	}
	LookAgainAtSwept(e, probed)
	if timesQueued(sess, found) != 0 || timesQueued(sess, probed) != 0 {
		t.Error("an address that needs no second look was queued")
	}
}

// A name stored while the address's own work is queued or under way cannot
// bring back a handler that already held back, so the second look waits
// for that work to finish, and is skipped when no handler held back.
func TestSecondLookWaitsForTheAddressesWork(t *testing.T) {
	old := sweepLookCheck
	sweepLookCheck = 10 * time.Millisecond
	t.Cleanup(func() { sweepLookCheck = old })

	sess := sweepSession(t, config.SweepProbesNamed)
	e := &et.Event{Session: sess}
	work := func(addr string) *dbt.Entity {
		ent := sweepStore(t, sess, addr)
		if err := sess.Backlog().Enqueue(ent); err != nil {
			t.Fatal(err)
		}
		return ent
	}
	// settled waits for the watcher of the second looks to end.
	settled := func() {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); sess.Stats().Background() != 0; {
			if time.Now().After(deadline) {
				t.Fatal("the second looks were not settled")
			}
			time.Sleep(sweepLookCheck)
		}
	}

	// A handler held back before the name was stored.
	busy := work("198.51.100.1")
	if !HoldSweptProbes(&et.Event{Session: sess, Entity: busy}) {
		t.Fatal("a swept address with no DNS name is probed")
	}
	nameAddress(t, sess, "www", busy)
	LookAgainAtSwept(e, busy)
	time.Sleep(5 * sweepLookCheck)
	if n, bg := timesQueued(sess, busy), sess.Stats().Background(); n != 1 || bg != 1 {
		t.Fatalf("with its work under way the address was queued %d times with %d background work, want 1 and 1",
			n, bg)
	}
	sess.FinishWork(busy.ID)
	settled()
	if n := timesQueued(sess, busy); n != 2 {
		t.Errorf("the address was queued %d times, want again once its work finished", n)
	}
	if HoldSweptProbes(&et.Event{Session: sess, Entity: busy}) {
		t.Error("the address is still not probed at its second look")
	}

	// The name was stored before any handler asked: none held back.
	calm := work("198.51.100.2")
	nameAddress(t, sess, "api", calm)
	LookAgainAtSwept(e, calm)
	if HoldSweptProbes(&et.Event{Session: sess, Entity: calm}) {
		t.Fatal("a swept address with a forward name is not probed")
	}
	sess.FinishWork(calm.ID)
	settled()
	if n := timesQueued(sess, calm); n != 1 {
		t.Errorf("an address no handler held back was queued %d times, want once", n)
	}
}

// A sweep stores an address the session does not have yet, once: an
// address swept again, or stored before the sweep reached it, is left as it
// is and not worked on again.
func TestSweepNewStoresEachAddressOnce(t *testing.T) {
	sess := sweepSession(t, config.SweepProbesAll)
	ctx := context.Background()
	src := &et.Source{Name: "DNS", Confidence: 100}
	ip := func(addr string) *oamnet.IPAddress {
		return &oamnet.IPAddress{Address: netip.MustParseAddr(addr), Type: "IPv4"}
	}

	if SweepNew(ctx, sess, ip("198.51.100.7"), src) == nil {
		t.Fatal("a new swept address was not stored")
	}
	if SweepNew(ctx, sess, ip("198.51.100.7"), src) != nil {
		t.Error("an address swept again was worked on again")
	}

	sess.Asset(t, ip("198.51.100.8"))
	if SweepNew(ctx, sess, ip("198.51.100.8"), src) != nil {
		t.Error("an address the session had already stored was worked on again")
	}
}
