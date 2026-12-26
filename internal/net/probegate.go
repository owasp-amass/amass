// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package net

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

// ProbeLimits bound how many active probes may reach one target at a time:
// per registered domain, per host name and per IP address. Each probe holds
// a slot in each from before it connects until it is done. Zero leaves a
// level unlimited.
type ProbeLimits struct {
	PerDomain  int
	PerName    int
	PerAddress int
}

// DefaultProbeLimits are the engine's limits unless set otherwise.
var DefaultProbeLimits = ProbeLimits{PerDomain: 16, PerName: 4, PerAddress: 8}

// IsZero reports whether no level is limited.
func (l ProbeLimits) IsZero() bool { return l.PerDomain <= 0 && l.PerName <= 0 && l.PerAddress <= 0 }

// level returns the limit of a level.
func (l ProbeLimits) level(name string) int {
	switch name {
	case gateDomain:
		return l.PerDomain
	case gateName:
		return l.PerName
	case gateAddress:
		return l.PerAddress
	}
	return 0
}

// ProbeGate holds probes to its limits. A target, or the CDN in front of it,
// judges the public IP address the probes come from, and one engine runs on
// each public address, so the engine's sessions share one gate; a session
// whose configuration asks for lower limits has a gate of its own too, which
// its probes pass first. The per-name probe pacer spaces when probes to one
// name start; the gate bounds how many are in flight, including across names
// that share an address, such as a CDN's edge, which slows a source address
// that opens too many connections at once. The gate is enforced in the probe
// HTTP client's transport and the active-route dialer, so every probe passes
// it, and a wait for a slot does not count against the probe's own timeouts.
type ProbeGate struct {
	limits ProbeLimits
	// lookup returns a name's addresses, through the resolvers of the
	// session whose context it is given; nil leaves the address level out
	lookup func(ctx context.Context, name string) ([]netip.Addr, error)
	onWait func(ctx context.Context, level string, d time.Duration)

	// onSilent, when set, is told the first time one of an address's ports
	// counts as silent
	onSilent func(addr string)

	mu     sync.Mutex
	slots  map[string]chan struct{} // "<level> <key>" -> its slots
	users  map[string]int           // probes holding or waiting on each
	addrs  map[string]cachedAddr    // host name -> its address
	silent map[string]*silence      // "address:port" -> its probes that connected and got no answer
	told   map[string]bool          // addresses onSilent was told of
}

// silence counts the probes in a row to one port of an address that
// connected but got no answer in time. Some hosts, or the firewall or CDN
// edge in front of them, accept a connection on every port and never answer,
// often while answering on the web ports; each probe there waits out its
// whole timeout, which holds the gate for everything behind it. After
// silentStrikes such probes, probes to that port of the address get
// silentBudget; a probe to it that gets an answer clears the count.
type silence struct {
	strikes int
	seen    time.Time
}

const (
	silentStrikes = 3
	silentBudget  = 4 * time.Second
	silentTTL     = 30 * time.Minute
	maxSilent     = 8192
)

type cachedAddr struct {
	addr    string
	expires time.Time
}

// The levels, in the order a probe takes them; the order, and taking the
// session's gate before the engine's, keep two probes from each holding what
// the other waits for.
const (
	gateDomain  = "domain"
	gateName    = "name"
	gateAddress = "address"
)

// addrTTL is how long a host name's address is remembered; maxGateAddrs
// bounds the names remembered.
const (
	addrTTL      = 10 * time.Minute
	maxGateAddrs = 8192
)

// NewProbeGate returns a gate with the limits. lookup resolves the names
// probed, for the address level; onWait, when set, is told of each wait,
// with the waiting probe's context.
func NewProbeGate(limits ProbeLimits, lookup func(ctx context.Context, name string) ([]netip.Addr, error),
	onWait func(ctx context.Context, level string, d time.Duration)) *ProbeGate {
	return &ProbeGate{limits: limits, lookup: lookup, onWait: onWait, slots: map[string]chan struct{}{},
		users: map[string]int{}, addrs: map[string]cachedAddr{}, silent: map[string]*silence{},
		told: map[string]bool{}}
}

// OnSilent sets the function told the first time one of an address's ports
// counts as silent.
func (g *ProbeGate) OnSilent(f func(addr string)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.onSilent = f
}

// Silent reports whether the probes to a port of an address have connected
// and gone unanswered silentStrikes times in a row lately.
func (g *ProbeGate) Silent(addr, port string) bool {
	if g == nil || addr == "" {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	s, ok := g.silent[net.JoinHostPort(addr, port)]
	return ok && s.strikes >= silentStrikes && time.Since(s.seen) < silentTTL
}

// noteProbe records how a probe to a port of addr ended: answered clears the
// count; a probe that connected and then timed out adds to it.
func (g *ProbeGate) noteProbe(addr, port string, connected, answered, timedOut bool) {
	if g == nil || addr == "" {
		return
	}
	key := net.JoinHostPort(addr, port)
	g.mu.Lock()
	if answered {
		delete(g.silent, key)
		g.mu.Unlock()
		return
	}
	if !connected || !timedOut {
		g.mu.Unlock()
		return
	}
	now := time.Now()
	s, ok := g.silent[key]
	if !ok || now.Sub(s.seen) >= silentTTL {
		if len(g.silent) >= maxSilent {
			for a, old := range g.silent {
				if now.Sub(old.seen) >= silentTTL {
					delete(g.silent, a)
				}
			}
			if len(g.silent) >= maxSilent {
				g.silent = map[string]*silence{}
			}
		}
		s = &silence{}
		g.silent[key] = s
	}
	s.strikes++
	s.seen = now
	became := s.strikes == silentStrikes && !g.told[addr]
	if became {
		if len(g.told) >= maxSilent {
			g.told = map[string]bool{}
		}
		g.told[addr] = true
	}
	notify := g.onSilent
	g.mu.Unlock()

	if became && notify != nil {
		notify(addr)
	}
}

// Limits returns the gate's limits.
func (g *ProbeGate) Limits() ProbeLimits {
	if g == nil {
		return ProbeLimits{}
	}
	return g.limits
}

// probeGateRef is what a session's context carries: the engine's gate, the
// session's own (or nil) and the session's context, whose end ends its
// waits.
type probeGateRef struct {
	engine  *ProbeGate
	own     *ProbeGate
	rate    *ProbeRate
	session context.Context
}

type probeGateKey struct{}

// WithProbeGate returns the session's context, ctx, carrying the engine's
// gate and the session's own (nil when its configuration sets no lower
// limits): the probes made with ctx and its children pass both, keep to the
// rate ctx carries (WithProbeRate), and their waits end when ctx does.
func WithProbeGate(ctx context.Context, engine, own *ProbeGate) context.Context {
	return context.WithValue(ctx, probeGateKey{}, probeGateRef{engine: engine, own: own, rate: probeRateFrom(ctx),
		session: ctx})
}

func probeGateFrom(ctx context.Context) probeGateRef {
	if ctx == nil {
		return probeGateRef{}
	}
	ref, _ := ctx.Value(probeGateKey{}).(probeGateRef)
	return ref
}

// AcquireProbe waits until a probe to host may go, by the gates ctx carries,
// and returns the function that releases it. Without a gate it returns at
// once. The wait ends with ctx or the session, whichever comes first.
func AcquireProbe(ctx context.Context, host string) (func(), error) {
	release, _, err := probeGateFrom(ctx).acquire(ctx, host)
	return release, err
}

// acquire takes the probe's slots in the session's gate, then the engine's,
// and returns the address the probe reaches ("" when unknown).
func (r probeGateRef) acquire(ctx context.Context, host string) (func(), string, error) {
	if r.engine == nil {
		return func() {}, "", nil
	}
	var done <-chan struct{}
	if r.session != nil {
		done = r.session.Done()
	}
	keys := r.engine.keys(ctx, host)
	var addr string
	for _, k := range keys {
		if k.level == gateAddress {
			addr = k.key
		}
	}

	var held []func()
	release := func() {
		for i := len(held) - 1; i >= 0; i-- {
			held[i]()
		}
	}
	for _, g := range []*ProbeGate{r.own, r.engine} {
		if g == nil {
			continue
		}
		rel, err := g.hold(ctx, done, keys)
		if err != nil {
			release()
			return func() {}, "", err
		}
		held = append(held, rel)
	}
	if err := r.rate.send(ctx, done); err != nil {
		release()
		return func() {}, "", err
	}

	var once sync.Once
	return func() { once.Do(release) }, addr, nil
}

type gateKey struct {
	level string
	key   string
}

// keys returns the levels a probe to host takes, in order: an address target
// is its own name and address; a name has its registered domain and the
// address it resolves to.
func (g *ProbeGate) keys(ctx context.Context, host string) []gateKey {
	host = strings.ToLower(strings.TrimSuffix(hostOnly(host), "."))
	if addr, err := netip.ParseAddr(host); err == nil {
		a := addr.Unmap().String()
		return []gateKey{{gateName, a}, {gateAddress, a}}
	}

	domain, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		domain = ""
	}
	return []gateKey{{gateDomain, domain}, {gateName, host}, {gateAddress, g.address(ctx, host)}}
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return strings.Trim(hostport, "[]")
}

// address returns the address a name's probes reach, remembered for
// addrTTL; "" when it does not resolve, which leaves the address level out.
func (g *ProbeGate) address(ctx context.Context, name string) string {
	if g.lookup == nil {
		return ""
	}
	now := time.Now()
	g.mu.Lock()
	if c, ok := g.addrs[name]; ok && now.Before(c.expires) {
		g.mu.Unlock()
		return c.addr
	}
	g.mu.Unlock()

	var addr string
	lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	if addrs, err := g.lookup(lctx, name); err == nil && len(addrs) > 0 {
		addr = addrs[0].Unmap().String()
	}
	cancel()

	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.addrs) >= maxGateAddrs {
		for n, c := range g.addrs {
			if !now.Before(c.expires) {
				delete(g.addrs, n)
			}
		}
		if len(g.addrs) >= maxGateAddrs {
			g.addrs = map[string]cachedAddr{}
		}
	}
	g.addrs[name] = cachedAddr{addr: addr, expires: now.Add(addrTTL)}
	return addr
}

// hold takes a slot for each of the keys this gate limits, waiting on ctx
// and done, and returns the function that gives them back; a cancelled wait
// gives back what it took.
func (g *ProbeGate) hold(ctx context.Context, done <-chan struct{}, keys []gateKey) (func(), error) {
	start := time.Now()
	var held []string
	release := func() {
		for i := len(held) - 1; i >= 0; i-- {
			g.give(held[i])
		}
	}

	for _, k := range keys {
		limit := g.limits.level(k.level)
		if limit <= 0 || k.key == "" {
			continue
		}
		slot := k.level + " " + k.key
		waited, err := g.take(ctx, done, slot, limit)
		if err != nil {
			release()
			return nil, err
		}
		held = append(held, slot)
		if waited && g.onWait != nil {
			g.onWait(ctx, k.level, time.Since(start))
		}
	}
	return release, nil
}

// take waits for one of slot's limit places and reports whether it waited.
func (g *ProbeGate) take(ctx context.Context, done <-chan struct{}, slot string, limit int) (bool, error) {
	g.mu.Lock()
	ch, ok := g.slots[slot]
	if !ok {
		ch = make(chan struct{}, limit)
		g.slots[slot] = ch
	}
	g.users[slot]++
	g.mu.Unlock()

	select {
	case ch <- struct{}{}:
		return false, nil
	default:
	}
	select {
	case ch <- struct{}{}:
		return true, nil
	case <-ctx.Done():
		g.leave(slot)
		return true, ctx.Err()
	case <-done:
		g.leave(slot)
		return true, context.Canceled
	}
}

// give returns a place taken in slot.
func (g *ProbeGate) give(slot string) {
	g.mu.Lock()
	ch := g.slots[slot]
	g.mu.Unlock()
	if ch != nil {
		<-ch
	}
	g.leave(slot)
}

// leave drops a probe from slot's users, and the slot once nobody uses it.
func (g *ProbeGate) leave(slot string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.users[slot]--; g.users[slot] <= 0 {
		delete(g.users, slot)
		delete(g.slots, slot)
	}
}

// gatedConn releases its probe's slots when it is closed.
type gatedConn struct {
	net.Conn
	release func()
}

func (c *gatedConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}
