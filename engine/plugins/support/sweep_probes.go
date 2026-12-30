// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/owasp-amass/amass/v6/config"
	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/amass/v6/internal/graph"
	amassnet "github.com/owasp-amass/amass/v6/internal/net"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamnet "github.com/owasp-amass/open-asset-model/network"
)

// A neighborhood sweep stores the addresses around a located host so their
// reverse DNS names are looked up. In a netblock the scope holds each of
// them is in scope, so an active run would probe every port of every one,
// and most are nothing: the probes of swept addresses are most of what such
// a run sends, nearly all unanswered. The configuration's
// options.sweep_probes says what a swept address with no DNS name gets
// (config.SweepProbesLikely, SweepProbesNamed, SweepProbesAll). The sweep
// marks what it stores (StoreSwept), the probe handlers ask before they
// probe (HoldSweptProbes), and an address that gains a forward name later
// is looked at again (LookAgainAtSwept). The first ports are tried in the
// background, one address each options.sweep_first_pace_ms
// (sweep_first_ports.go).

// sweepDial makes the dial function the first ports are connected to with;
// tests replace it.
var sweepDial = amassnet.NewActiveDialContext

// maxSweepVerdicts bounds the swept addresses whose verdicts, and whose
// second looks, are remembered; each is emptied when it is full.
const maxSweepVerdicts = 1 << 16

// sweepLookCheck is how often the swept addresses waiting for a second
// look are checked for their own work being finished; tests shorten it.
var sweepLookCheck = 5 * time.Second

// sweepVerdict is whether the probes of one address are held back. The
// first ports are tried once for the session; whether the address has a
// DNS name is asked again each time, since a name can be stored at any
// moment. told is set once a handler was told to hold back.
type sweepVerdict struct {
	mu      sync.Mutex
	decided bool
	held    bool
	told    bool
}

// sweepProbes holds, for a session and an address's entity ID, the verdict
// on its probes and whether its second look was already considered
// (looked), and for a session, the addresses whose second look waits for
// their own work to finish (waiting, by entity ID) and its paced first-port
// checks (checks). A session has a watcher (watchLooks) while it has an
// entry in waiting.
var sweepProbes = struct {
	sync.Mutex
	verdicts map[writtenKey]*sweepVerdict
	looked   map[writtenKey]bool
	waiting  map[uuid.UUID]map[string]*dbt.Entity
	checks   map[uuid.UUID]*firstPortChecks
}{verdicts: map[writtenKey]*sweepVerdict{}, looked: map[writtenKey]bool{},
	waiting: map[uuid.UUID]map[string]*dbt.Entity{}, checks: map[uuid.UUID]*firstPortChecks{}}

// sweepProbesLimited reports whether the run holds back the probes of some
// swept addresses: it is active and options.sweep_probes is not "all".
func sweepProbesLimited(cfg *config.Config) bool {
	return cfg != nil && cfg.Active && cfg.SweepProbes() != config.SweepProbesAll
}

// StoreSwept stores an address a neighborhood sweep reached, as CreateAsset
// does, and in a run that holds back the probes of swept addresses marks it
// as swept by src (graph.SweptByProp).
func StoreSwept(ctx context.Context, sess et.Session, ip *oamnet.IPAddress, src *et.Source) (*dbt.Entity, error) {
	ent, err := CreateAsset(ctx, sess, ip, src)
	if err != nil || ent == nil || src == nil || !sweepProbesLimited(sess.Config()) {
		return ent, err
	}

	AddProperty(ctx, sess, ent, graph.SweptByProp, src.Name, src)
	return ent, nil
}

// SweepNew stores an address a sweep reached, as StoreSwept does, unless the
// session already has it, and returns the entity it stored, or nil. Sweeps
// around nearby hosts overlap, and the dns and horizontals plugins sweep
// the same neighborhoods, so the session remembers each address its sweeps
// stored or found stored and asks the database about an address only once.
func SweepNew(ctx context.Context, sess et.Session, ip *oamnet.IPAddress, src *et.Source) *dbt.Entity {
	b := SweepBudgetFor(sess)
	key := ip.Address.String()
	if b.sweptBefore(key) {
		return nil
	}

	if _, err := sess.DB().FindEntitiesByContent(ctx, oam.IPAddress, sess.StartTime(), 1,
		dbt.ContentFilters{"address": key}); err == nil {
		b.markSwept(key)
		return nil
	}
	ent, err := StoreSwept(ctx, sess, ip, src)
	if err != nil || ent == nil {
		return nil
	}

	b.markSwept(key)
	return ent
}

func (b *SweepBudget) sweptBefore(addr string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.swept[addr]
}

func (b *SweepBudget) markSwept(addr string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.swept == nil {
		b.swept = map[string]bool{}
	}
	b.swept[addr] = true
}

// HoldSweptProbes reports whether the active probes of the event's address
// are held back: the run limits the probes of swept addresses, a sweep of
// this run stored the address, it has no DNS name, and either the option is
// "named" or none of the first ports showed a host (showsLife). The first
// ports are tried once for the session. With a pace
// (options.sweep_first_pace_ms) they are tried later, in the background:
// the handlers are told to hold back at once, and an address that then
// shows a host is looked at again (queueFirstPorts). With no pace the first
// probe handler that asks tries them itself, while the others wait. A
// handler that asks later is told to hold back only if the address still
// has no DNS name and has not shown a host. A handler told to hold
// back sends nothing and does not mark the address as probed, so a second
// look (LookAgainAtSwept), a later run, or one with another setting, probes
// it. Each address held back is counted in the session's network use under
// the handler that asked.
func HoldSweptProbes(e *et.Event) bool {
	if e == nil || e.Session == nil || e.Entity == nil || !sweepProbesLimited(e.Session.Config()) {
		return false
	}
	ip, ok := e.Entity.Asset.(*oamnet.IPAddress)
	if !ok {
		return false
	}
	source := pluginCaller()

	k := writtenKey{session: e.Session.ID(), key: e.Entity.ID}
	sweepProbes.Lock()
	v, ok := sweepProbes.verdicts[k]
	if !ok {
		if len(sweepProbes.verdicts) >= maxSweepVerdicts {
			sweepProbes.verdicts = map[writtenKey]*sweepVerdict{}
		}
		v = &sweepVerdict{}
		sweepProbes.verdicts[k] = v
	}
	sweepProbes.Unlock()

	v.mu.Lock()
	if !v.decided {
		v.held, v.decided = holdSwept(e, ip, source), true
	} else if v.held {
		// a name may have been stored since the verdict was reached
		ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
		v.held = !addressNamed(ctx, e.Session.DB(), e.Entity)
		cancel()
	}
	held := v.held
	v.told = v.told || held
	v.mu.Unlock()

	if held {
		et.NetUsageFrom(e.Session.Ctx()).ProbesHeld(source)
	}
	return held
}

// holdSwept reaches the verdict for HoldSweptProbes. source names the
// handler the first ports' probes are counted under.
func holdSwept(e *et.Event, ip *oamnet.IPAddress, source string) bool {
	if !sweptUnnamed(e) {
		return false
	}

	cfg := e.Session.Config()
	if cfg.SweepProbes() == config.SweepProbesNamed {
		return true
	}
	ports := ScopePorts(cfg, cfg.SweepFirstPorts())
	if len(ports) == 0 {
		// nothing may be tried first, so nothing says no host is there
		return false
	}
	pace := cfg.SweepFirstPace()
	if pace <= 0 {
		return !showsLife(e, ip, ports, source)
	}
	// held back until its turn comes; one that shows a host then is
	// looked at again
	queueFirstPorts(e, ip, ports, source, pace)
	return true
}

// sweptUnnamed reports whether the event's address is one that a sweep of
// this session reached and that has no DNS name.
func sweptUnnamed(e *et.Event) bool {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()
	return sweptThisRun(ctx, e.Session, e.Entity) && !addressNamed(ctx, e.Session.DB(), e.Entity)
}

// sweptThisRun reports whether a neighborhood sweep of this session stored
// the address: its mark was written since the session started.
func sweptThisRun(ctx context.Context, sess et.Session, addr *dbt.Entity) bool {
	tags, err := sess.DB().FindEntityTags(ctx, addr, sess.StartTime(), graph.SweptByProp)
	return err == nil && len(tags) > 0
}

// addressNamed reports whether an address has a DNS name: a forward name
// resolves to it, or its reverse DNS lookup was answered.
func addressNamed(ctx context.Context, db SweepDB, addr *dbt.Entity) bool {
	if in, _ := db.IncomingEdges(ctx, addr, time.Time{}, "dns_record"); len(in) > 0 {
		return true
	}

	out, _ := db.OutgoingEdges(ctx, addr, time.Time{}, "ptr_record")
	for _, edge := range out {
		if edge.ToEntity == nil {
			continue
		}
		// the alias is linked before the query is answered
		if answers, _ := db.OutgoingEdges(ctx, edge.ToEntity, time.Time{}); len(answers) > 0 {
			return true
		}
	}
	return false
}

// showsLife connects to each of the ports of the address, paced as any
// probe of a host is and through the session's active route and probe
// gate, and reports whether a host showed itself: a connection was accepted
// or refused. A port nothing answers on says nothing. The connections are
// counted as probes of source.
func showsLife(e *et.Event, ip *oamnet.IPAddress, ports []int, source string) bool {
	sess := e.Session
	dial := sweepDial(sess.Config().ProbeTimeout())
	host := ip.Address.String()

	results := make(chan bool, len(ports))
	for _, port := range ShufflePorts(ports) {
		go func() {
			defer Guard(sess, "sweep: a probe for life", func() { results <- false })
			if err := PaceProbe(e, host); err != nil {
				results <- false
				return
			}

			// the dial has its own timeout, which starts after its wait
			// for the session's connections and at the probe gate: a
			// time limit here would count a port that waited as silent
			sess.NetSem().Acquire()
			start := time.Now()
			conn, err := dial(sess.Ctx(), "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
			sess.NetSem().Release()
			if conn != nil {
				_ = conn.Close()
			}

			outcome := ProbeOutcome(err)
			et.NetUsageFrom(sess.Ctx()).Probed(source, outcome, time.Since(start))
			results <- outcome == et.ProbeAnswered || outcome == et.ProbeRefused
		}()
	}

	alive := false
	for range ports {
		if <-results {
			alive = true
		}
	}
	return alive
}

// LookAgainAtSwept gives an address a second look when a forward DNS name
// has just been stored for it: the engine works on an address once in a
// run, and a sweep that reached this one first may have held back its
// probes because it had no name then. The address is put back in the
// session's backlog, once, when its own work is finished: an address still
// queued or under way cannot be queued again, and a handler that has
// already held back does not run again in the same pass, so the second
// look waits for the pass to end (watchLooks). At the second look the
// handlers find the address named and probe every port; the ones that had
// run in full find it done and send nothing again.
func LookAgainAtSwept(e *et.Event, addr *dbt.Entity) {
	if e == nil || e.Session == nil || addr == nil || !sweepProbesLimited(e.Session.Config()) {
		return
	}
	sess := e.Session
	if !firstLook(writtenKey{session: sess.ID(), key: addr.ID}) {
		return
	}

	ctx, cancel := context.WithTimeout(sess.Ctx(), 10*time.Second)
	defer cancel()
	if sweptThisRun(ctx, sess, addr) {
		lookWhenFinished(sess, addr)
	}
}

// firstLook reports whether the address's second look has not been
// considered in the session yet, and records that it now has: an address
// gets one, for its first forward name or for the host its first ports
// showed, whichever comes first.
func firstLook(k writtenKey) bool {
	sweepProbes.Lock()
	defer sweepProbes.Unlock()

	if sweepProbes.looked[k] {
		return false
	}
	if len(sweepProbes.looked) >= maxSweepVerdicts {
		sweepProbes.looked = map[writtenKey]bool{}
	}
	sweepProbes.looked[k] = true
	return true
}

// lookWhenFinished puts a swept address back in the session's backlog for
// its second look: at once when its own work is finished, and otherwise
// when it is (watchLooks).
func lookWhenFinished(sess et.Session, addr *dbt.Entity) {
	// finished, or never queued: nothing to wait for
	if sess.Backlog().Finished(addr.ID)[addr.ID] || !sess.Backlog().Has(addr) {
		queueSecondLook(sess, addr)
		return
	}

	sweepProbes.Lock()
	waiting, watched := sweepProbes.waiting[sess.ID()]
	if !watched {
		waiting = map[string]*dbt.Entity{}
		sweepProbes.waiting[sess.ID()] = waiting
	}
	waiting[addr.ID] = addr
	sweepProbes.Unlock()

	if !watched {
		// counted before the watcher starts, so the session is not
		// reported finished between an address's work and its second look
		sess.Stats().AddBackground(1)
		go func() {
			defer Guard(sess, "sweep: watching second looks")
			watchLooks(sess)
		}()
	}
}

// queueSecondLook puts a swept address whose own work is finished back in
// the session's backlog, unless this engine knows that none of its probe
// handlers held back: then there is nothing to make up for.
func queueSecondLook(sess et.Session, addr *dbt.Entity) {
	sweepProbes.Lock()
	v := sweepProbes.verdicts[writtenKey{session: sess.ID(), key: addr.ID}]
	sweepProbes.Unlock()

	if v != nil {
		v.mu.Lock()
		probed := v.decided && !v.told
		v.mu.Unlock()
		if probed {
			return
		}
	}
	_ = sess.Backlog().Enqueue(addr)
}

// watchLooks gives the session's waiting addresses their second look as
// their own work finishes, asking the backlog about all of them at once
// every sweepLookCheck. It ends when none is waiting or the session ends,
// and counts as the session's background work while it runs.
func watchLooks(sess et.Session) {
	defer sess.Stats().AddBackground(-1)

	tick := time.NewTicker(sweepLookCheck)
	defer tick.Stop()
	for {
		select {
		case <-sess.Ctx().Done():
			sweepProbes.Lock()
			delete(sweepProbes.waiting, sess.ID())
			sweepProbes.Unlock()
			return
		case <-tick.C:
		}

		sweepProbes.Lock()
		ids := make([]string, 0, len(sweepProbes.waiting[sess.ID()]))
		for id := range sweepProbes.waiting[sess.ID()] {
			ids = append(ids, id)
		}
		sweepProbes.Unlock()

		finished := sess.Backlog().Finished(ids...)

		sweepProbes.Lock()
		waiting := sweepProbes.waiting[sess.ID()]
		var ready []*dbt.Entity
		for id := range finished {
			if addr, ok := waiting[id]; ok {
				ready = append(ready, addr)
				delete(waiting, id)
			}
		}
		none := len(waiting) == 0
		if none {
			delete(sweepProbes.waiting, sess.ID())
		}
		sweepProbes.Unlock()

		for _, addr := range ready {
			queueSecondLook(sess, addr)
		}
		if none {
			return
		}
	}
}
