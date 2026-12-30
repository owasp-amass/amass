// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package pacer

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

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
