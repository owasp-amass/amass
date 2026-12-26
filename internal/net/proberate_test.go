// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package net

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Every probe of the enumeration keeps to its rate, over HTTP or not and
// whatever host it goes to, and waiting costs a probe none of its own time.
func TestProbeRateHoldsEveryProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx = WithProbeRate(ctx, 20)
	ctx = WithProbeGate(ctx, NewProbeGate(ProbeLimits{}, nil, nil), nil)

	var mu sync.Mutex
	var sent []time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, time.Now())
	}))
	defer srv.Close()

	client := &http.Client{Transport: GateTransport(http.DefaultTransport, time.Second)}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			// far less time than the last probe waits for its turn
			pctx, pcancel := context.WithTimeout(ctx, 100*time.Millisecond)
			defer pcancel()
			if i%2 == 0 {
				release, err := AcquireProbe(ctx, "198.51.100.4:22")
				if err != nil {
					t.Error(err)
				}
				mu.Lock()
				sent = append(sent, time.Now())
				mu.Unlock()
				release()
				return
			}
			req, _ := http.NewRequestWithContext(pctx, http.MethodGet, srv.URL, nil)
			resp, err := client.Do(req)
			if err != nil {
				t.Errorf("a probe that waited its turn failed: %v", err)
				return
			}
			_ = resp.Body.Close()
		})
	}
	wg.Wait()

	slices.SortFunc(sent, func(a, b time.Time) int { return a.Compare(b) })
	if len(sent) != 8 {
		t.Fatalf("%d probes were sent, want 8", len(sent))
	}
	if took := sent[7].Sub(sent[0]); took < 300*time.Millisecond {
		t.Errorf("8 probes at 20 a second took %s, want at least 350ms", took)
	}
}

func TestProbeRateEndsWithTheSession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ctx = WithProbeRate(ctx, 0.01)
	ctx = WithProbeGate(ctx, NewProbeGate(ProbeLimits{}, nil, nil), nil)
	if release, err := AcquireProbe(ctx, "198.51.100.4"); err != nil {
		t.Fatal(err)
	} else {
		release()
	}

	time.AfterFunc(20*time.Millisecond, cancel)
	if _, err := AcquireProbe(context.WithoutCancel(ctx), "198.51.100.4"); err == nil {
		t.Error("a probe waited past the session's end")
	}
	if err := WaitProbeTurn(ctx); !errors.Is(err, context.Canceled) && err == nil {
		t.Errorf("a turn was given after the session ended")
	}
	if WithProbeRate(context.Background(), 0) != context.Background() {
		t.Error("no rate still changed the context")
	}
}

// A dial's own time starts when its turn comes.
func TestActiveDialWaitsOutsideItsTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	ctx := WithProbeRate(context.Background(), 5)
	ctx = WithProbeGate(ctx, NewProbeGate(ProbeLimits{}, nil, nil), nil)
	release, err := AcquireProbe(ctx, "198.51.100.4")
	if err != nil {
		t.Fatal(err)
	}
	release()

	dctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	// the guard refuses the address after the wait, which is past dctx's end
	if _, err := NewActiveDialContext(time.Second)(dctx, "tcp", ln.Addr().String()); !errors.Is(err, ErrInternalAddress) {
		t.Errorf("the dial ended with %v, want it made and the internal address refused", err)
	}
}

func TestHeaderTransport(t *testing.T) {
	var got []string
	base := roundTrip(func(req *http.Request) (*http.Response, error) {
		got = append(got, req.URL.Host+" "+req.Header.Get("X-Bug-Bounty"))
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	})
	rt := HeaderTransport(base, map[string]string{"X-Bug-Bounty": "tester"}, func(host string) bool {
		return host == "www.example.com"
	})
	for _, u := range []string{"https://www.example.com:8443/", "https://bucket.example.net/"} {
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		if _, err := rt.RoundTrip(req); err != nil {
			t.Fatal(err)
		}
		if req.Header.Get("X-Bug-Bounty") != "" {
			t.Error("the caller's request was changed")
		}
	}
	if want := "www.example.com:8443 tester|bucket.example.net "; strings.Join(got, "|") != want {
		t.Errorf("sent %q, want %q", strings.Join(got, "|"), want)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }
