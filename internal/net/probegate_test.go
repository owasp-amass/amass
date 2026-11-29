// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package net

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// newTestGate returns a gate whose names all resolve to one CDN edge address.
func newTestGate(limits ProbeLimits) *ProbeGate {
	return NewProbeGate(limits, func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	}, nil)
}

// inFlight runs hosts' probes through the gate at once and returns the most
// that held their slots together.
func inFlight(t *testing.T, g *ProbeGate, hosts []string) int {
	t.Helper()
	return inFlightRef(t, probeGateRef{engine: g}, hosts)
}

func inFlightRef(t *testing.T, ref probeGateRef, hosts []string) int {
	t.Helper()
	var now, most atomic.Int32
	var wg sync.WaitGroup
	for _, h := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, _, err := ref.acquire(context.Background(), h)
			if err != nil {
				t.Error(err)
				return
			}
			n := now.Add(1)
			for {
				m := most.Load()
				if n <= m || most.CompareAndSwap(m, n) {
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
			now.Add(-1)
			release()
		}()
	}
	wg.Wait()
	return int(most.Load())
}

// Names that share an address are held to the address's limit together.
func TestProbeGateLimitsAnAddressAcrossNames(t *testing.T) {
	g := newTestGate(ProbeLimits{PerAddress: 3})
	var hosts []string
	for _, n := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		hosts = append(hosts, n+".example.com:8443")
	}
	if got := inFlight(t, g, hosts); got != 3 {
		t.Errorf("%d probes reached one address at once, want 3", got)
	}
	if len(g.slots) != 0 || len(g.users) != 0 {
		t.Errorf("slots were kept after every probe ended: %v %v", g.slots, g.users)
	}
}

// One name's probes are held to the name's limit, and a registered domain's
// names to the domain's.
func TestProbeGateLimitsNamesAndDomains(t *testing.T) {
	g := NewProbeGate(ProbeLimits{PerName: 2}, nil, nil)
	hosts := []string{"www.example.com:80", "www.example.com:443", "www.example.com:8080", "www.example.com:8443"}
	if got := inFlight(t, g, hosts); got != 2 {
		t.Errorf("%d probes reached one name at once, want 2", got)
	}

	g = NewProbeGate(ProbeLimits{PerDomain: 2}, nil, nil)
	hosts = []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com"}
	if got := inFlight(t, g, hosts); got != 2 {
		t.Errorf("%d probes reached one registered domain at once, want 2", got)
	}
}

func TestProbeGateKeys(t *testing.T) {
	g := newTestGate(DefaultProbeLimits)
	keys := g.keys(context.Background(), "[2001:db8::1]:443")
	if len(keys) != 2 || keys[0].key != "2001:db8::1" || keys[1].level != gateAddress {
		t.Errorf("an address's keys = %+v", keys)
	}
	keys = g.keys(context.Background(), "WWW.Example.COM.:8443")
	if len(keys) != 3 || keys[0].key != "example.com" || keys[1].key != "www.example.com" ||
		keys[2].key != "203.0.113.10" {
		t.Errorf("a name's keys = %+v", keys)
	}
}

// A wait ends with the session and holds nothing.
func TestProbeGateWaitEndsWithTheSession(t *testing.T) {
	g := newTestGate(ProbeLimits{PerAddress: 1})
	hold, _, err := probeGateRef{engine: g}.acquire(context.Background(), "a.example.com")
	if err != nil {
		t.Fatal(err)
	}
	session, end := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		end()
	}()
	ref := probeGateFrom(WithProbeGate(session, g, nil))
	if _, _, err := ref.acquire(context.Background(), "b.example.com"); err == nil {
		t.Fatal("the wait outlived the session")
	}
	hold()
	if len(g.slots) != 0 {
		t.Errorf("an ended wait kept its slot: %v", g.slots)
	}
}

// An enumeration's own lower limit holds its probes below the engine's.
func TestProbeGateSessionLimitIsLower(t *testing.T) {
	ref := probeGateRef{engine: newTestGate(ProbeLimits{PerAddress: 4}), own: NewProbeGate(ProbeLimits{PerAddress: 2},
		nil, nil)}
	hosts := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com"}
	if got := inFlightRef(t, ref, hosts); got != 2 {
		t.Errorf("%d probes reached one address at once, want the enumeration's 2", got)
	}
}

// A request that waits for its slot still gets the time it had when it came:
// two probes of one name, each with 400ms, one place, each answered in 250ms.
func TestGateTransportWaitKeepsTheProbeTime(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(250 * time.Millisecond)
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)

	session, end := context.WithCancel(context.Background())
	t.Cleanup(end)
	ctx := WithProbeGate(session, NewProbeGate(ProbeLimits{PerName: 1}, nil, nil), nil)
	client := &http.Client{Transport: GateTransport(nil, time.Second)}

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rctx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
			defer cancel()
			req, _ := http.NewRequestWithContext(rctx, http.MethodGet, srv.URL, nil)
			resp, err := client.Do(req)
			if err == nil {
				_, err = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("a probe that waited for its slot failed: %v", err)
		}
	}
}

// The transport's limit, which replaces the client's Timeout, starts once a
// request may go: three probes of one name, one place, each answered in
// 250ms, with a 400ms limit, all succeed.
func TestGateTransportLimitStartsAfterTheWait(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(250 * time.Millisecond)
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)

	session, end := context.WithCancel(context.Background())
	t.Cleanup(end)
	ctx := WithProbeGate(session, NewProbeGate(ProbeLimits{PerName: 1}, nil, nil), nil)
	client := &http.Client{Transport: GateTransport(nil, 400*time.Millisecond)}

	var wg sync.WaitGroup
	var failed atomic.Int32
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
			resp, err := client.Do(req)
			if err == nil {
				_, err = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
			}
			if err != nil {
				failed.Add(1)
				t.Log(err)
			}
		}()
	}
	wg.Wait()
	if failed.Load() != 0 {
		t.Errorf("%d probes that waited for their slot failed", failed.Load())
	}
}

// A port of an address whose probes connect and go unanswered three times in
// a row counts as silent until one of them gets an answer; an answer on
// another port does not clear it, and the address is told of once.
func TestProbeGateSilentAddress(t *testing.T) {
	var told []string
	g := NewProbeGate(DefaultProbeLimits, nil, nil)
	g.OnSilent(func(addr string) { told = append(told, addr) })

	g.noteProbe("192.0.2.7", "8443", false, false, true) // never connected: a filtered port
	g.noteProbe("192.0.2.7", "8443", true, false, true)
	g.noteProbe("192.0.2.7", "8443", true, false, true)
	if g.Silent("192.0.2.7", "8443") {
		t.Fatal("silent after two unanswered probes")
	}
	g.noteProbe("192.0.2.7", "443", true, true, false) // the web port answers
	g.noteProbe("192.0.2.7", "8443", true, false, true)
	if !g.Silent("192.0.2.7", "8443") || g.Silent("192.0.2.7", "443") || len(told) != 1 {
		t.Fatalf("8443 should be silent and 443 not: told %v", told)
	}
	for range 3 {
		g.noteProbe("192.0.2.7", "9443", true, false, true)
	}
	if !g.Silent("192.0.2.7", "9443") || len(told) != 1 {
		t.Errorf("a second silent port told again: %v", told)
	}
	g.noteProbe("192.0.2.7", "8443", true, true, false)
	if g.Silent("192.0.2.7", "8443") {
		t.Error("still silent after an answer")
	}
}

// Through the transport: a server that accepts and never answers becomes
// silent after three probes.
func TestGateTransportFindsASilentAddress(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-block }))
	t.Cleanup(func() { close(block); srv.Close() })

	session, end := context.WithCancel(context.Background())
	t.Cleanup(end)
	g := NewProbeGate(DefaultProbeLimits, nil, nil)
	ctx := WithProbeGate(session, g, nil)
	client := &http.Client{Transport: GateTransport(nil, 200*time.Millisecond)}

	for range 3 {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		if resp, err := client.Do(req); err == nil {
			_ = resp.Body.Close()
			t.Fatal("a server that never answers answered")
		}
	}
	u, _ := url.Parse(srv.URL)
	if !g.Silent("127.0.0.1", u.Port()) {
		t.Error("the address that never answered is not silent")
	}
}

// A redirect's next request goes through the gate again after the probe's
// own deadline was spent waiting: it still gets the transport's limit.
func TestGateTransportRedirectAfterAWait(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, srv.URL+"/home", http.StatusMovedPermanently)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)

	session, end := context.WithCancel(context.Background())
	t.Cleanup(end)
	g := NewProbeGate(ProbeLimits{PerName: 1}, nil, nil)
	ctx := WithProbeGate(session, g, nil)
	client := &http.Client{Transport: GateTransport(nil, time.Second)}

	// another probe of the name holds the only place past the request's deadline
	hold, _, err := probeGateFrom(ctx).acquire(ctx, srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(300*time.Millisecond, hold)

	rctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(rctx, http.MethodGet, srv.URL+"/", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("a probe redirected after its wait failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.Request.URL.Path != "/home" {
		t.Errorf("the redirect was not followed: %s", resp.Request.URL)
	}
}
