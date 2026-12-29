// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package net

import (
	"context"

	"golang.org/x/time/rate"
)

// ProbeRate holds the active probes of one enumeration to a number a second,
// whichever hosts they go to. Every probe passes it at the probe gate, as
// the last thing before it is sent. A probe also takes a turn first
// (WaitProbeTurn), before it holds anything other work needs, so the probes
// that wait at the gate stay few.
type ProbeRate struct {
	turns *rate.Limiter
	sends *rate.Limiter
}

type probeRateKey struct{}

// WithProbeRate returns the session's context, ctx, holding its probes to
// perSecond; zero or less leaves them unlimited.
func WithProbeRate(ctx context.Context, perSecond float64) context.Context {
	if perSecond <= 0 {
		return ctx
	}
	return context.WithValue(ctx, probeRateKey{}, &ProbeRate{
		turns: rate.NewLimiter(rate.Limit(perSecond), 1),
		sends: rate.NewLimiter(rate.Limit(perSecond), 1),
	})
}

func probeRateFrom(ctx context.Context) *ProbeRate {
	if ctx == nil {
		return nil
	}
	r, _ := ctx.Value(probeRateKey{}).(*ProbeRate)
	return r
}

// WaitProbeTurn waits until the enumeration's rate lets another probe start.
func WaitProbeTurn(ctx context.Context) error {
	if r := probeRateFrom(ctx); r != nil {
		return r.turns.Wait(ctx)
	}
	return ctx.Err()
}

// send waits until a probe may be sent, or until done.
func (r *ProbeRate) send(ctx context.Context, done <-chan struct{}) error {
	if r == nil {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if done != nil {
		// unguarded: it only waits, and cancels what waits with it
		go func() {
			select {
			case <-done:
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	return r.sends.Wait(ctx)
}
