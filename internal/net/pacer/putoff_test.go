// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package pacer

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// hostOf is the host name of a test server.
func hostOf(srv *httptest.Server) string {
	h := strings.TrimPrefix(srv.URL, "http://")
	return h[:strings.LastIndexByte(h, ':')]
}

// notices collects the requests a context's notice is told were put off.
type notices struct {
	mu  sync.Mutex
	got []*PutOff
}

func (n *notices) note(off *PutOff) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.got = append(n.got, off)
}

func (n *notices) all() []*PutOff {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]*PutOff(nil), n.got...)
}

// getCtx sends a GET with ctx.
func getCtx(ctx context.Context, c *http.Client, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

// A request whose turn is further off than maxWait is put off at once: it
// does not wait, takes no turn, and its notice and the hook are told when
// the host can be asked again.
func TestFarTurnIsPutOff(t *testing.T) {
	p, c := newPacer()
	srv, hits := server(t, nil, nil)
	host := hostOf(srv)
	s := p.host(host)
	s.mu.Lock()
	s.next = c.now().Add(maxWait + 3*time.Minute)
	s.mu.Unlock()

	var hooked []*PutOff
	p.OnPutOff(func(_ context.Context, off *PutOff) { hooked = append(hooked, off) })
	var n notices
	client := &http.Client{Transport: p.Transport(nil)}
	err := getCtx(WithNotice(context.Background(), n.note), client, srv.URL)

	var off *PutOff
	if !errors.As(err, &off) || !errors.Is(err, ErrSlowed) || off.Reason != PutOffSlowed || off.Host != host {
		t.Fatalf("err %v, want a slowed put-off", err)
	}
	if want := c.now().Add(3 * time.Minute); !off.Until.Equal(want) {
		t.Errorf("until %v, want %v (when the wait is maxWait)", off.Until, want)
	}
	if hits.Load() != 0 || len(c.waits()) != 0 {
		t.Errorf("a put-off request was sent (%d) or waited (%v)", hits.Load(), c.waits())
	}
	s.mu.Lock()
	next := s.next
	s.mu.Unlock()
	if !next.Equal(c.now().Add(maxWait + 3*time.Minute)) {
		t.Errorf("a put-off request took a turn: next %v", next)
	}
	if got := n.all(); len(got) != 1 || got[0] != off || len(hooked) != 1 || hooked[0] != off {
		t.Errorf("notice %v, hook %v", got, hooked)
	}
}

// A request whose own deadline comes before its turn is put off at once,
// rather than waiting to run out of time without being sent.
func TestDeadlineBeforeTurnIsPutOff(t *testing.T) {
	p, c := newPacer()
	// the client's deadline is on the real clock
	c.t = time.Now()
	srv, hits := server(t, nil, nil)
	s := p.host(hostOf(srv))
	s.mu.Lock()
	s.next = c.now().Add(2 * time.Minute)
	s.mu.Unlock()

	var n notices
	client := &http.Client{Transport: p.Transport(nil), Timeout: time.Minute}
	err := getCtx(WithNotice(context.Background(), n.note), client, srv.URL)
	var off *PutOff
	if !errors.As(err, &off) || off.Reason != PutOffDeadline {
		t.Fatalf("err %v, want a deadline put-off", err)
	}
	if hits.Load() != 0 || len(c.waits()) != 0 || len(n.all()) != 1 {
		t.Errorf("hits %d, waits %v, notices %d", hits.Load(), c.waits(), len(n.all()))
	}
}

// While the breaker is open a request is put off until the cooldown ends,
// and its notice is told.
func TestPausedHostPutsOffUntilCooldownEnds(t *testing.T) {
	p, c := newPacer()
	srv, _ := server(t, []int{503, 503, 503, 503, 503}, nil)
	client := &http.Client{Transport: p.Transport(nil)}
	for range openAfter {
		_, _ = get(t, client, srv.URL)
	}

	var n notices
	err := getCtx(WithNotice(context.Background(), n.note), client, srv.URL)
	var off *PutOff
	if !errors.As(err, &off) || !errors.Is(err, ErrUnavailable) || off.Reason != PutOffPaused {
		t.Fatalf("err %v, want a paused put-off", err)
	}
	s := p.host(hostOf(srv))
	s.mu.Lock()
	until := s.openUntil
	s.mu.Unlock()
	if !off.Until.Equal(until) || !until.After(c.now()) || len(n.all()) != 1 {
		t.Errorf("until %v, open until %v, notices %d", off.Until, until, len(n.all()))
	}
}

// TransportWithin gives a request its limit after its wait: a wait longer
// than the limit does not use it up, and a request that takes longer than
// the limit once sent is a timeout, and a refusal.
func TestTransportWithinStartsAfterTheWait(t *testing.T) {
	p, c := newPacer()
	slow := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			select {
			case <-slow:
			case <-r.Context().Done():
			}
		}
		_, _ = io.WriteString(w, "answer")
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(slow) })

	s := p.host(hostOf(srv))
	s.mu.Lock()
	s.next = c.now().Add(2 * time.Minute)
	s.mu.Unlock()

	client := &http.Client{Transport: p.TransportWithin(nil, 300*time.Millisecond)}
	resp, err := client.Get(srv.URL + "/fine")
	if err != nil {
		t.Fatalf("a request waiting longer than its limit failed: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || string(body) != "answer" {
		t.Fatalf("body %q, %v", body, err)
	}
	if w := c.waits(); len(w) != 1 || w[0] != 2*time.Minute {
		t.Errorf("waits %v, want the 2m turn", w)
	}

	if err := getCtx(context.Background(), client, srv.URL+"/slow"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v, want the limit's deadline", err)
	}
	s.mu.Lock()
	failures := s.failures
	s.mu.Unlock()
	if failures != 1 {
		t.Errorf("failures %d: a request over its limit is a refusal", failures)
	}
}

// Put-off requests are logged once in toldEvery for a host and reason; a
// pause is not, since its opening is.
func TestPutOffIsLoggedOnce(t *testing.T) {
	p, c := newPacer()
	var buf strings.Builder
	var mu sync.Mutex
	p.SetLogger(slog.New(slog.NewTextHandler(&lockedWriter{w: &buf, mu: &mu}, nil)))
	srv, _ := server(t, nil, nil)
	s := p.host(hostOf(srv))
	client := &http.Client{Transport: p.Transport(nil)}

	far := func() {
		s.mu.Lock()
		s.next = c.now().Add(maxWait + time.Minute)
		s.mu.Unlock()
		_ = getCtx(context.Background(), client, srv.URL)
	}
	far()
	far()
	c.advance(toldEvery)
	far()

	mu.Lock()
	out := buf.String()
	mu.Unlock()
	if n := strings.Count(out, "data source requests put off"); n != 2 {
		t.Errorf("logged %d times, want 2:\n%s", n, out)
	}
}
