// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package pacer paces HTTP requests to each data source host adaptively. A
// host that refuses for load (429, 502, 503, 504) or times out is asked less
// often, honoring its Retry-After; each answer it gives restores the pace a
// step; and a host that keeps refusing is left alone for a cooldown, after
// which one trial request decides whether it is back (a circuit breaker).
// The state is shared by every session in the process, since a provider that
// is overloaded is overloaded for all of them.
//
// A request is never left to give up while it waits its turn. One whose turn
// is further off than maxWait, or would come after its own deadline, or that
// arrives while the breaker is open, is put off: it fails at once with a
// *PutOff saying when the host can be asked again, and the context's notice
// (WithNotice) is told, so the caller can ask again then even when the code
// that made the request drops the error. TransportWithin gives a request its
// time limit after its wait, so the wait never counts against it.
//
// Transport wraps the round tripper of a client that queries data sources.
// Active probes of a target are paced elsewhere (the probe pacer) and must
// not be wrapped: a target's 503 is evidence about the target, not a reason
// to pace a data source.
package pacer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The pacing and breaker settings.
const (
	// firstStep is the spacing after the first refusal; each further refusal
	// doubles it up to maxSpacing.
	firstStep  = time.Second
	maxSpacing = 2 * time.Minute
	// maxRetryAfter caps a host's Retry-After.
	maxRetryAfter = 15 * time.Minute
	// recovery is the share of the spacing an answer keeps; below minSpacing
	// the spacing is dropped.
	recovery   = 0.75
	minSpacing = 50 * time.Millisecond
	// openAfter consecutive refusals open the breaker for cooldown, doubled
	// at each reopening up to maxCooldown.
	openAfter   = 5
	cooldown    = 10 * time.Minute
	maxCooldown = time.Hour
	// maxWait is the longest a request waits its turn; one whose turn is
	// further off is put off.
	maxWait = 5 * time.Minute
	// trialWait is how long a request arriving during a trial is put off.
	trialWait = time.Minute
	// toldEvery is how often a host's put-off requests are logged.
	toldEvery = 5 * time.Minute
)

// Why a request was put off (PutOff.Reason).
const (
	PutOffPaused   = "paused"
	PutOffSlowed   = "slowed"
	PutOffDeadline = "deadline"
)

// ErrUnavailable is returned, without a request being sent, for a host whose
// breaker is open.
var ErrUnavailable = errors.New("pacer: the source is refusing requests; not asking again until its cooldown ends")

// ErrSlowed is returned, without a request being sent, for a request whose
// turn at a slowed host is further off than it can wait.
var ErrSlowed = errors.New("pacer: the source's next turn is too far off; the request was put off")

// PutOff is a request the pacer did not send: its host, why (PutOffPaused,
// PutOffSlowed or PutOffDeadline) and from when the host can be asked again.
// It wraps ErrUnavailable for a paused host and ErrSlowed otherwise.
type PutOff struct {
	Host   string
	Reason string
	Until  time.Time
}

func (e *PutOff) Error() string {
	return fmt.Sprintf("%v (%s, until %s)", e.Unwrap(), e.Host, e.Until.UTC().Format(time.RFC3339))
}

func (e *PutOff) Unwrap() error {
	if e.Reason == PutOffPaused {
		return ErrUnavailable
	}
	return ErrSlowed
}

type noticeKey struct{}

// WithNotice returns ctx whose requests that the pacer puts off are told to
// f, so the code that called for them learns of it even when the code that
// made them drops the error.
func WithNotice(ctx context.Context, f func(*PutOff)) context.Context {
	return context.WithValue(ctx, noticeKey{}, f)
}

// state is one host's pacing.
type state struct {
	mu        sync.Mutex
	spacing   time.Duration
	next      time.Time // no request before this
	failures  int       // consecutive refusals
	openUntil time.Time // breaker open until this
	cooldown  time.Duration
	trial     bool // a half-open trial request is in flight
	denied    bool // its last answer to a credential was a 401 or 403
}

// Pacer holds every host's state.
type Pacer struct {
	mu     sync.Mutex
	hosts  map[string]*state
	now    func() time.Time
	sleep  func(context.Context, time.Duration) error
	log    *slog.Logger
	onWait func(ctx context.Context, host string, d time.Duration)
	// onDenied is told of each request whose credential a host denied
	onDenied func(ctx context.Context, host string)
	// onPutOff is told of each request put off
	onPutOff func(ctx context.Context, off *PutOff)
	// told is when each host's put-off requests were last logged, by host
	// and reason
	told map[string]time.Time
}

// New returns an empty Pacer.
func New() *Pacer {
	return &Pacer{hosts: map[string]*state{}, now: time.Now, sleep: sleepCtx, told: map[string]time.Time{}}
}

// Default is the process-wide Pacer the session clients share.
var Default = New()

// SetLogger sets where state changes and failed requests are logged; nil
// leaves them unlogged.
func (p *Pacer) SetLogger(l *slog.Logger) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.log = l
}

// OnWait sets a hook called after each wait the pacer imposes, with the
// request's context, so a session can count its waits.
func (p *Pacer) OnWait(f func(ctx context.Context, host string, d time.Duration)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.onWait = f
}

// OnDenied sets a hook called each time a host answers a request that
// carried a credential with 401 or 403, with the request's context, so a
// session can report the data sources that did not accept its keys.
func (p *Pacer) OnDenied(f func(ctx context.Context, host string)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.onDenied = f
}

// OnPutOff sets a hook called for each request put off, with the request's
// context, so a session can count them.
func (p *Pacer) OnPutOff(f func(ctx context.Context, off *PutOff)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.onPutOff = f
}

func (p *Pacer) host(name string) *state {
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.hosts[name]
	if !ok {
		s = &state{cooldown: cooldown}
		p.hosts[name] = s
	}
	return s
}

func (p *Pacer) logger() *slog.Logger {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.log
}

// Transport returns base wrapped by p.
func (p *Pacer) Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &transport{p: p, base: base}
}

// TransportWithin is Transport for a client with no Timeout of its own:
// each request is given limit once its wait is over, reading its body
// included, so waiting its turn never uses up its time.
func (p *Pacer) TransportWithin(base http.RoundTripper, limit time.Duration) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &transport{p: p, base: base, limit: limit}
}

// PageTransport is Transport for a client that fetches a target's pages.
// The URLs of pages carry whatever the site wrote in them, a token
// included, so a 401 or 403 there says nothing about a key of ours and is
// not reported as a denied credential.
func (p *Pacer) PageTransport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &transport{p: p, base: base, pages: true}
}

// PageTransportWithin is PageTransport with TransportWithin's time limit.
func (p *Pacer) PageTransportWithin(base http.RoundTripper, limit time.Duration) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &transport{p: p, base: base, pages: true, limit: limit}
}

type transport struct {
	p    *Pacer
	base http.RoundTripper
	// pages marks a client that fetches pages and not data sources
	pages bool
	// limit, when set, is each request's time once its wait is over
	limit time.Duration
}

// cancelBody ends a request's time limit when its body is closed.
type cancelBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelBody) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	host := strings.ToLower(req.URL.Hostname())
	if host == "" {
		return t.base.RoundTrip(req)
	}

	s := t.p.host(host)
	deadline, _ := req.Context().Deadline()
	wait, err := t.p.admit(host, s, deadline)
	if err != nil {
		var off *PutOff
		if errors.As(err, &off) {
			t.p.putOff(req.Context(), off)
		}
		return nil, err
	}
	if wait > 0 {
		if err := t.p.sleep(req.Context(), wait); err != nil {
			t.p.abandon(s)
			return nil, err
		}
		t.p.mu.Lock()
		hook := t.p.onWait
		t.p.mu.Unlock()
		if hook != nil {
			hook(req.Context(), host, wait)
		}
	}

	// the caller's own context says whether the caller gave up; the time
	// limit, when there is one, starts now
	caller := req.Context()
	var cancel context.CancelFunc
	if t.limit > 0 {
		var ctx context.Context
		ctx, cancel = context.WithTimeout(caller, t.limit)
		req = req.WithContext(ctx)
	}

	start := t.p.now()
	resp, err := t.base.RoundTrip(req)
	if cancel != nil {
		if err != nil || resp == nil || resp.Body == nil {
			cancel()
		} else {
			resp.Body = &cancelBody{ReadCloser: resp.Body, cancel: cancel}
		}
	}
	t.p.logFailure(req, caller, resp, err, t.p.now().Sub(start))
	if !t.pages {
		t.p.denial(req, resp, host, s)
		fail(caller, host, resp, err)
	}
	switch {
	case err != nil && caller.Err() != nil:
		// the caller gave up; that says nothing about the host
		t.p.abandon(s)
	case refused(resp, err):
		t.p.refusal(host, s, retryAfter(resp, t.p.now()))
	default:
		t.p.answer(host, s)
	}
	return resp, err
}

// admit decides whether a request may go and how long it must wait first;
// a request it puts off (a *PutOff) takes no turn. deadline is the
// request's own, or zero.
func (p *Pacer) admit(host string, s *state, deadline time.Time) (time.Duration, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := p.now()
	if !s.openUntil.IsZero() {
		switch {
		case now.Before(s.openUntil):
			return 0, &PutOff{Host: host, Reason: PutOffPaused, Until: s.openUntil}
		case s.trial:
			return 0, &PutOff{Host: host, Reason: PutOffPaused, Until: now.Add(trialWait)}
		}
	}

	var wait time.Duration
	if s.next.After(now) {
		wait = s.next.Sub(now)
	}
	switch {
	case wait > maxWait:
		return 0, &PutOff{Host: host, Reason: PutOffSlowed, Until: now.Add(wait - maxWait)}
	case wait > 0 && !deadline.IsZero() && now.Add(wait).After(deadline):
		return 0, &PutOff{Host: host, Reason: PutOffDeadline, Until: now.Add(wait)}
	}
	if !s.openUntil.IsZero() {
		// the cooldown is over: one trial request decides
		s.trial = true
	}
	// the next request waits at least the spacing after this one
	s.next = now.Add(wait + s.spacing)
	return wait, nil
}

// Notify tells ctx's notice (WithNotice) of work put off by other means
// than the pacer, such as a source's own rate limit, so the caller can ask
// again from off.Until.
func Notify(ctx context.Context, off *PutOff) {
	if f, ok := ctx.Value(noticeKey{}).(func(*PutOff)); ok && f != nil && off != nil {
		f(off)
	}
}

// putOff tells the request's notice and the OnPutOff hook of a request put
// off, and logs it, once in toldEvery for a host and reason.
func (p *Pacer) putOff(ctx context.Context, off *PutOff) {
	Notify(ctx, off)

	p.mu.Lock()
	hook := p.onPutOff
	key := off.Host + "|" + off.Reason
	now := p.now()
	tell := now.Sub(p.told[key]) >= toldEvery
	if tell {
		p.told[key] = now
	}
	p.mu.Unlock()
	if hook != nil {
		hook(ctx, off)
	}
	if l := p.logger(); l != nil && tell && off.Reason != PutOffPaused {
		// a pause is logged when it begins
		l.Info("data source requests put off until their turn is nearer", "host", off.Host, "reason", off.Reason,
			"until", off.Until.UTC().Format(time.RFC3339))
	}
}

// abandon releases a trial a caller gave up on.
func (p *Pacer) abandon(s *state) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trial = false
}

func (p *Pacer) refusal(host string, s *state, after time.Duration) {
	s.mu.Lock()
	now := p.now()
	s.failures++
	switch s.spacing {
	case 0:
		s.spacing = firstStep
	default:
		s.spacing = min(2*s.spacing, maxSpacing)
	}
	if next := now.Add(max(s.spacing, after)); next.After(s.next) {
		s.next = next
	}

	var opened bool
	var until time.Time
	switch {
	case s.trial:
		// the trial failed: stay open, longer
		s.trial = false
		s.cooldown = min(2*s.cooldown, maxCooldown)
		s.openUntil, opened, until = now.Add(s.cooldown), true, now.Add(s.cooldown)
	case s.openUntil.IsZero() && s.failures >= openAfter:
		s.openUntil, opened, until = now.Add(s.cooldown), true, now.Add(s.cooldown)
	}
	spacing := s.spacing
	s.mu.Unlock()

	if l := p.logger(); l != nil && opened {
		l.Warn("data source refusing requests; pausing it", "host", host, "until", until.UTC().Format(time.RFC3339),
			"consecutive_refusals", openAfter, "spacing", spacing.String())
	}
}

func (p *Pacer) answer(host string, s *state) {
	s.mu.Lock()
	closed := !s.openUntil.IsZero()
	s.failures, s.trial = 0, false
	s.openUntil, s.cooldown = time.Time{}, cooldown
	if s.spacing > 0 {
		s.spacing = time.Duration(float64(s.spacing) * recovery)
		if s.spacing < minSpacing {
			s.spacing = 0
		}
	}
	s.mu.Unlock()

	if l := p.logger(); l != nil && closed {
		l.Info("data source answering again; resuming it", "host", host)
	}
}

// logFailure logs a data source request that failed, timed out or got an
// error status, so a run's missing results can be traced to the source. A
// 404 or 410 is an answer (nothing there), and a request its caller gave up
// on says nothing about the source; neither is logged. Only the host and
// path are logged: a query can carry an API key.
func (p *Pacer) logFailure(req *http.Request, caller context.Context, resp *http.Response, err error,
	took time.Duration) {
	l := p.logger()
	if l == nil || (err != nil && caller.Err() != nil) {
		return
	}
	attrs := []any{"host", req.URL.Host, "path", req.URL.Path, "took", took.Round(time.Millisecond).String()}
	switch {
	case err != nil:
		attrs = append(attrs, "error", err.Error())
	case resp != nil && resp.StatusCode >= 400 && resp.StatusCode != http.StatusNotFound &&
		resp.StatusCode != http.StatusGone:
		attrs = append(attrs, "status", resp.StatusCode)
	default:
		return
	}
	l.Info("data source request failed", attrs...)
}

// credentialed reports whether req carries a credential: an Authorization
// header, or a header or query parameter whose name ends in key or token
// (X-Key, API-KEY, apikey, access_token).
func credentialed(req *http.Request) bool {
	names := func(name string) bool {
		name = strings.ToLower(name)
		return name == "authorization" || strings.HasSuffix(name, "key") || strings.HasSuffix(name, "token")
	}
	for name := range req.Header {
		if names(name) {
			return true
		}
	}
	for name := range req.URL.Query() {
		if names(name) {
			return true
		}
	}
	return false
}

// denial handles a host's 401 or 403 to a request that carried a
// credential. To the plugin that asked, a denied key reads like a source
// with nothing to say, so it is told to OnDenied every time, and warned
// about once: again only after the host has accepted a credential. Only the
// host and path are logged.
func (p *Pacer) denial(req *http.Request, resp *http.Response, host string, s *state) {
	if resp == nil || !credentialed(req) {
		return
	}
	denied := resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden

	s.mu.Lock()
	first := denied && !s.denied
	if denied || resp.StatusCode < http.StatusMultipleChoices {
		s.denied = denied
	}
	s.mu.Unlock()
	if !denied {
		return
	}

	p.mu.Lock()
	hook := p.onDenied
	p.mu.Unlock()
	if hook != nil {
		hook(req.Context(), host)
	}
	if l := p.logger(); l != nil && first {
		l.Warn("data source denied a request that carried credentials; check its API key", "host", req.URL.Host,
			"path", req.URL.Path, "status", resp.StatusCode)
	}
}

// refused reports whether a round trip was the host refusing for load: a
// 429, 502, 503 or 504, or a timeout or refused connection. Any other answer,
// a 404 or a 500 included, is an answer.
func refused(resp *http.Response, err error) bool {
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return true
		}
		return errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "connection refused") ||
			strings.Contains(err.Error(), "connection reset")
	}
	if resp == nil {
		return false
	}
	switch resp.StatusCode {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	}
	return false
}

// RetryAfter reads the value of a Retry-After header, a number of seconds or
// an HTTP date, as the wait from now. The wait of a date already past is
// negative. ok is false when the value is neither. It is the one reading of
// the header: the pacer, the model clients and the vulnerability feeds each
// put their own cap on the wait.
func RetryAfter(value string, now time.Time) (wait time.Duration, ok bool) {
	v := strings.TrimSpace(value)
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(v); err == nil && secs >= 0 {
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(v); err == nil {
		return t.Sub(now), true
	}
	return 0, false
}

// retryAfter reads a response's Retry-After, capped at maxRetryAfter.
func retryAfter(resp *http.Response, now time.Time) time.Duration {
	if resp == nil {
		return 0
	}

	d, _ := RetryAfter(resp.Header.Get("Retry-After"), now)
	return min(max(d, 0), maxRetryAfter)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
