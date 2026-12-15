// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"context"
	"log/slog"
	"sort"
	"sync"
)

// EventTally counts what became of a session's events at each plugin's
// handlers, so a run whose events finished fast can be told apart from one
// whose work was done: a handler that ran, one the configuration does not
// call for, one the scope kept back, one waiting on a decision, one a data
// source put off, and one the session ended before. The counters are carried
// in the session's context, like NetUsage.
type EventTally struct {
	mu      sync.Mutex
	plugins map[string]*HandlerTally
	// putOff counts the requests a data source put off, by host
	putOff map[string]int
}

// HandlerTally is what became of the events one plugin's handlers were given.
type HandlerTally struct {
	// Ran counts the calls that did their work, Failed those that returned
	// an error.
	Ran    int
	Failed int
	// Skipped counts the events the configuration does not call the plugin
	// for, and Held those outside its reach, kept for a wider scope.
	Skipped int
	Held    int
	// Parked counts the calls waiting on an admission decision.
	Parked int
	// PutOff counts the calls a data source put off, Retried the calls made
	// again for them, and GaveUp the events still put off after the last
	// retry.
	PutOff  int
	Retried int
	GaveUp  int
	// Ended counts the events the session ended before the plugin saw.
	Ended int
}

// What became of an event at a handler, for EventTally.Note.
const (
	EventRan = iota
	EventFailed
	EventSkipped
	EventHeld
	EventParked
	EventPutOff
	EventRetried
	EventGaveUp
	EventEnded
)

// maxTallyPlugins bounds the plugins counted per session; further plugins
// are counted together.
const maxTallyPlugins = 512

type eventTallyKey struct{}

// WithEventTally returns ctx carrying t.
func WithEventTally(ctx context.Context, t *EventTally) context.Context {
	return context.WithValue(ctx, eventTallyKey{}, t)
}

// EventTallyFrom returns the counters ctx carries, or nil; a nil EventTally
// counts nothing.
func EventTallyFrom(ctx context.Context) *EventTally {
	if ctx == nil {
		return nil
	}
	t, _ := ctx.Value(eventTallyKey{}).(*EventTally)
	return t
}

// Note counts what became of one event at one of the plugin's handlers.
func (t *EventTally) Note(plugin string, what int) {
	if t == nil {
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.plugins == nil {
		t.plugins = map[string]*HandlerTally{}
	}
	h, ok := t.plugins[plugin]
	if !ok {
		if len(t.plugins) >= maxTallyPlugins {
			plugin = "other"
		}
		if h, ok = t.plugins[plugin]; !ok {
			h = &HandlerTally{}
			t.plugins[plugin] = h
		}
	}

	switch what {
	case EventRan:
		h.Ran++
	case EventFailed:
		h.Failed++
	case EventSkipped:
		h.Skipped++
	case EventHeld:
		h.Held++
	case EventParked:
		h.Parked++
	case EventPutOff:
		h.PutOff++
	case EventRetried:
		h.Retried++
	case EventGaveUp:
		h.GaveUp++
	case EventEnded:
		h.Ended++
	}
}

// PutOffAt counts a request the data source at host put off.
func (t *EventTally) PutOffAt(host string) {
	if t == nil {
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.putOff == nil {
		t.putOff = map[string]int{}
	}
	if _, ok := t.putOff[host]; !ok && len(t.putOff) >= maxTallyPlugins {
		host = "other"
	}
	t.putOff[host]++
}

// Counts returns the counts so far, by plugin.
func (t *EventTally) Counts() map[string]HandlerTally {
	out := map[string]HandlerTally{}
	if t == nil {
		return out
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	for p, h := range t.plugins {
		out[p] = *h
	}
	return out
}

// PutOffs returns the requests put off so far, by host.
func (t *EventTally) PutOffs() map[string]int {
	out := map[string]int{}
	if t == nil {
		return out
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	for h, n := range t.putOff {
		out[h] = n
	}
	return out
}

// add returns h with o's counts added.
func (h HandlerTally) add(o HandlerTally) HandlerTally {
	h.Ran += o.Ran
	h.Failed += o.Failed
	h.Skipped += o.Skipped
	h.Held += o.Held
	h.Parked += o.Parked
	h.PutOff += o.PutOff
	h.Retried += o.Retried
	h.GaveUp += o.GaveUp
	h.Ended += o.Ended
	return h
}

// attrs are the counts as log attributes, leaving out the zeros.
func (h HandlerTally) attrs() []any {
	var out []any
	for _, c := range []struct {
		name string
		n    int
	}{{"ran", h.Ran}, {"failed", h.Failed}, {"skipped", h.Skipped}, {"held", h.Held}, {"parked", h.Parked},
		{"put_off", h.PutOff}, {"retried", h.Retried}, {"gave_up", h.GaveUp}, {"ended", h.Ended}} {
		if c.n > 0 {
			out = append(out, c.name, c.n)
		}
	}
	return out
}

// Log writes the counts so far: one line for every plugin together, one per
// plugin whose handlers did anything but run or skip, the most such events
// first, and one per data source host that put requests off.
func (t *EventTally) Log(l *slog.Logger, msg string) {
	if t == nil || l == nil {
		return
	}

	counts := t.Counts()
	var total HandlerTally
	var notable []string
	for p, h := range counts {
		total = total.add(h)
		if h.Failed+h.Held+h.Parked+h.PutOff+h.GaveUp+h.Ended > 0 {
			notable = append(notable, p)
		}
	}
	if len(counts) == 0 {
		return
	}

	l.Info(msg, total.attrs()...)
	odd := func(h HandlerTally) int { return h.Failed + h.Held + h.Parked + h.PutOff + h.GaveUp + h.Ended }
	sort.Slice(notable, func(i, j int) bool {
		if a, b := odd(counts[notable[i]]), odd(counts[notable[j]]); a != b {
			return a > b
		}
		return notable[i] < notable[j]
	})
	for _, p := range notable {
		l.Info(msg+": by plugin", append([]any{"plugin", p}, counts[p].attrs()...)...)
	}

	offs := t.PutOffs()
	hosts := make([]string, 0, len(offs))
	for h := range offs {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		l.Info(msg+": requests put off", "source", h, "requests", offs[h])
	}
}
