// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package net

import (
	"context"
	"io"
	"net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"time"
)

// GateTransport wraps the round tripper of the client that probes targets'
// hosts, so every HTTP probe passes the engine's probe gate. A request waits
// for its slots first; then it gets the whole time it had left when it
// arrived, at most limit, so waiting does not use up the probe's timeout.
// limit takes the place of the client's own Timeout, which would count the
// wait, so the client must not set one. Its slots are held until the
// response body is closed or that time runs out.
func GateTransport(base http.RoundTripper, limit time.Duration) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &gateTransport{base: base, limit: limit}
}

type gateTransport struct {
	base  http.RoundTripper
	limit time.Duration
}

// Limit returns the most time a request is given once its slots are held.
func (t *gateTransport) Limit() time.Duration { return t.limit }

func (t *gateTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ref := probeGateFrom(req.Context())
	if ref.engine == nil {
		return t.base.RoundTrip(req)
	}

	arrived := time.Now()
	deadline, timed := req.Context().Deadline()
	// the wait ends with the session, not with the probe's own deadline
	detached := context.WithoutCancel(req.Context())
	release, addr, err := ref.acquire(detached, req.URL.Host)
	if err != nil {
		return nil, err
	}

	// the probe's own deadline counts when it is still ahead; a redirect's
	// next request arrives with the deadline the first one spent waiting for
	// the gate, and gets the transport's limit instead
	budget := t.limit
	if remaining := deadline.Sub(arrived); timed && remaining > 0 && (budget <= 0 || remaining < budget) {
		budget = remaining
	}
	// a port of an address that accepts connections and never answers gets
	// short waits
	port := requestPort(req)
	if ref.engine.Silent(addr, port) && (budget <= 0 || budget > silentBudget) {
		budget = silentBudget
	}
	ctx, cancel := context.WithCancel(detached)
	if budget > 0 {
		cancel()
		ctx, cancel = context.WithTimeout(detached, budget)
	}
	stopSession := func() bool { return false }
	if ref.session != nil {
		stopSession = context.AfterFunc(ref.session, cancel)
	}
	var once sync.Once
	done := func() {
		once.Do(func() {
			stopSession()
			cancel()
			release()
		})
	}
	// a body nobody closes still gives its slots back when the time is up
	stopTimer := context.AfterFunc(ctx, done)

	// connected: the TCP connection was made (a TLS handshake that then
	// hangs still counts), or a kept connection was reused
	var connected atomic.Bool
	traced := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		ConnectDone: func(_, _ string, err error) {
			if err == nil {
				connected.Store(true)
			}
		},
		GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
	})
	resp, err := t.base.RoundTrip(req.WithContext(traced))
	ref.engine.noteProbe(addr, port, connected.Load(), err == nil, IsTimeout(err))
	if err != nil {
		stopTimer()
		done()
		return nil, err
	}
	resp.Body = &gatedBody{ReadCloser: resp.Body, done: func() { stopTimer(); done() }}
	return resp, nil
}

// requestPort returns the port a request goes to, its scheme's when the URL
// names none.
func requestPort(req *http.Request) string {
	if p := req.URL.Port(); p != "" {
		return p
	}
	if req.URL.Scheme == "https" {
		return "443"
	}
	return "80"
}

// gatedBody gives its request's slots back when it is closed.
type gatedBody struct {
	io.ReadCloser
	done func()
}

func (b *gatedBody) Close() error {
	err := b.ReadCloser.Close()
	b.done()
	return err
}
