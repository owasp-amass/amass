// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package net

import (
	"context"
	"io"
	"net/http"
	"sync"
	"time"
)

// GateTransport wraps the round tripper of the client that probes targets'
// hosts, so every HTTP probe passes the engine's probe gate. A request waits
// for its slots first; then it gets the whole time it had left when it
// arrived, so waiting does not use up the probe's timeout. Its slots are held
// until the response body is closed or that time runs out.
func GateTransport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &gateTransport{base: base}
}

type gateTransport struct {
	base http.RoundTripper
}

func (t *gateTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ref := probeGateFrom(req.Context())
	if ref.engine == nil {
		return t.base.RoundTrip(req)
	}

	arrived := time.Now()
	deadline, timed := req.Context().Deadline()
	// the wait ends with the session, not with the probe's own deadline
	detached := context.WithoutCancel(req.Context())
	release, err := ref.acquire(detached, req.URL.Host)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(detached)
	if timed {
		cancel()
		ctx, cancel = context.WithTimeout(detached, deadline.Sub(arrived))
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

	resp, err := t.base.RoundTrip(req.WithContext(ctx))
	if err != nil {
		stopTimer()
		done()
		return nil, err
	}
	resp.Body = &gatedBody{ReadCloser: resp.Body, done: func() { stopTimer(); done() }}
	return resp, nil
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
