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

	"github.com/owasp-amass/amass/v5/config"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	dbt "github.com/owasp-amass/asset-db/types"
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
// is looked at again (LookAgainAtSwept).

// sweepDial makes the dial function the first ports are connected to with;
// tests replace it.
var sweepDial = amassnet.NewActiveDialContext

// maxSweepVerdicts bounds the swept addresses whose verdicts, and whose
// second looks, are remembered; each is emptied when it is full.
const maxSweepVerdicts = 1 << 16

// sweepVerdict is whether the probes of one address are held back, decided
// once for the session.
type sweepVerdict struct {
	mu      sync.Mutex
	decided bool
	held    bool
}

// sweepProbes holds, for a session and an address's entity ID, the verdict
// on its probes, and whether a forward name was stored for it after the
// sweep (looked): such an address is probed whatever the verdict was.
var sweepProbes = struct {
	sync.Mutex
	verdicts map[writtenKey]*sweepVerdict
	looked   map[writtenKey]bool
}{verdicts: map[writtenKey]*sweepVerdict{}, looked: map[writtenKey]bool{}}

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

	AddProperty(ctx, sess, ent, graph.SweptByProp, src.Name)
	return ent, nil
}

// HoldSweptProbes reports whether the active probes of the event's address
// are held back: the run limits the probes of swept addresses, a sweep of
// this run stored the address, it has no DNS name, and either the option is
// "named" or none of the first ports showed a host (showsLife). The answer
// is reached once for the session, by the first probe handler that asks.
// A handler told to hold back sends nothing and does not mark the address
// as probed, so a later run, or one with another setting, probes it. Each
// address held back is counted in the session's network use under the
// handler that asked.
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
	}
	held := v.held
	v.mu.Unlock()

	// a forward name stored since, or while the verdict was reached
	sweepProbes.Lock()
	held = held && !sweepProbes.looked[k]
	sweepProbes.Unlock()

	if held {
		et.NetUsageFrom(e.Session.Ctx()).ProbesHeld(source)
	}
	return held
}

// holdSwept reaches the verdict for HoldSweptProbes. source names the
// handler the first ports' probes are counted under.
func holdSwept(e *et.Event, ip *oamnet.IPAddress, source string) bool {
	sess := e.Session
	ctx, cancel := context.WithTimeout(sess.Ctx(), 30*time.Second)
	defer cancel()

	if !sweptThisRun(ctx, sess, e.Entity) || addressNamed(ctx, sess.DB(), e.Entity) {
		return false
	}

	cfg := sess.Config()
	if cfg.SweepProbes() == config.SweepProbesNamed {
		return true
	}
	ports := ScopePorts(cfg, cfg.SweepFirstPorts())
	if len(ports) == 0 {
		// nothing may be tried first, so nothing says no host is there
		return false
	}
	return !showsLife(e, ip, ports, source)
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
	base := sess.Config().ProbeTimeout()
	to := amassnet.ActiveTimeout(sess.Ctx(), base)
	dial := sweepDial(base)
	host := ip.Address.String()

	results := make(chan bool, len(ports))
	for _, port := range ShufflePorts(ports) {
		go func() {
			if err := PaceProbe(e, host); err != nil {
				results <- false
				return
			}

			// the dial's own timeout decides; this only bounds a dial
			// that does not keep to it
			ctx, cancel := context.WithTimeout(sess.Ctx(), to+time.Second)
			defer cancel()

			sess.NetSem().Acquire()
			start := time.Now()
			conn, err := dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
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
// session's backlog, once, unless this engine knows its probes were not
// held back. Its handlers then find it named and probe every port; the
// ones that had run in full find it done and send nothing again.
func LookAgainAtSwept(e *et.Event, addr *dbt.Entity) {
	if e == nil || e.Session == nil || addr == nil || !sweepProbesLimited(e.Session.Config()) {
		return
	}
	sess := e.Session

	k := writtenKey{session: sess.ID(), key: addr.ID}
	sweepProbes.Lock()
	if sweepProbes.looked[k] {
		sweepProbes.Unlock()
		return
	}
	if len(sweepProbes.looked) >= maxSweepVerdicts {
		sweepProbes.looked = map[writtenKey]bool{}
	}
	sweepProbes.looked[k] = true
	v := sweepProbes.verdicts[k]
	sweepProbes.Unlock()

	if v != nil && v.mu.TryLock() {
		probed := v.decided && !v.held
		v.mu.Unlock()
		if probed {
			return
		}
	}

	ctx, cancel := context.WithTimeout(sess.Ctx(), 10*time.Second)
	defer cancel()
	if sweptThisRun(ctx, sess, addr) {
		_ = sess.Backlog().Enqueue(addr)
	}
}
