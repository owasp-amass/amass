// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"log/slog"
	"sort"
	"time"
)

// Probe outcomes for NetUsage.Probed.
const (
	// ProbeAnswered: the target answered, whatever it said.
	ProbeAnswered = iota
	// ProbeRefused: the port is closed (the connection was refused).
	ProbeRefused
	// ProbeNoAnswer: nothing answered while connecting, as with a port a
	// firewall drops.
	ProbeNoAnswer
	// ProbeTimedOut: the connection was made but the answer did not come in
	// time, which is what a probe burst a host or the network cannot keep
	// up with looks like.
	ProbeTimedOut
	// ProbeFailed: any other error, such as a reset or a TLS failure.
	ProbeFailed
	// ProbeUnresolved: the lookup of the target's name failed or did not
	// finish in time, so no connection was tried. It says nothing of the
	// target: the name's host may be up.
	ProbeUnresolved
	probeOutcomes
)

var probeOutcomeKeys = [probeOutcomes]string{"answered", "refused", "no_answer", "timed_out", "failed", "unresolved"}

// ProbeUsage counts one probe plugin's probes by outcome, and the addresses
// whose probes it held back (NetUsage.ProbesHeld).
type ProbeUsage struct {
	Outcomes [probeOutcomes]int
	Took     time.Duration
	Held     int
}

// Probed records one active probe by source, its outcome and how long it
// took.
func (u *NetUsage) Probed(source string, outcome int, took time.Duration) {
	if u == nil {
		return
	}
	if outcome < 0 || outcome >= probeOutcomes {
		outcome = ProbeFailed
	}

	u.mu.Lock()
	defer u.mu.Unlock()

	p := u.probesOf(source)
	p.Outcomes[outcome]++
	p.Took += took
}

// probesOf returns the counts of a source, made when it has none yet. The
// caller holds the lock.
func (u *NetUsage) probesOf(source string) *ProbeUsage {
	if u.probes == nil {
		u.probes = map[string]*ProbeUsage{}
	}
	p, ok := u.probes[source]
	if !ok {
		p = &ProbeUsage{}
		u.probes[source] = p
	}
	return p
}

// ProbesHeld records that source held back its probes of one address: a
// swept address that shows no sign of a host (options.sweep_probes).
func (u *NetUsage) ProbesHeld(source string) {
	if u == nil {
		return
	}

	u.mu.Lock()
	defer u.mu.Unlock()

	u.probesOf(source).Held++
}

// Probes returns the probe counts so far, by source.
func (u *NetUsage) Probes() map[string]ProbeUsage {
	out := map[string]ProbeUsage{}
	if u == nil {
		return out
	}

	u.mu.Lock()
	defer u.mu.Unlock()

	for s, p := range u.probes {
		out[s] = *p
	}
	return out
}

// logProbes writes one line per probe source, by outcome.
func (u *NetUsage) logProbes(l *slog.Logger, msg string) {
	probes := u.Probes()
	sources := make([]string, 0, len(probes))
	for s := range probes {
		sources = append(sources, s)
	}
	sort.Strings(sources)

	for _, s := range sources {
		p := probes[s]
		attrs := []any{"source", s}
		total := 0
		for i, n := range p.Outcomes {
			attrs = append(attrs, probeOutcomeKeys[i], n)
			total += n
		}
		attrs = append(attrs, "probes", total, "took", p.Took.Round(time.Millisecond).String())
		if p.Held > 0 {
			attrs = append(attrs, "addresses_held", p.Held)
		}
		l.Info(msg+": probes", attrs...)
	}
}
