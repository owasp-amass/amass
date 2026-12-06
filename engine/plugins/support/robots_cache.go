// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
)

// Two plugins read a host's robots.txt in a session: the web files'
// Robots-Sitemaps, for its sitemaps and Disallow paths, and the crawler, for
// its rules. Each request for a robots.txt URL is sent once a session: its
// answer (status, headers, body) is kept until the session ends, and the
// plugin that asks second, or asks again, reads the kept answer. Each keeps
// its own limits and redirect rules, following redirects hop by hop through
// FetchRobots. A request that fails is not kept, so a retry asks the host
// again.

// RobotsAnswer is a robots.txt request's answer: at most the asker's
// maxBytes of its body, Truncated when there was more.
type RobotsAnswer struct {
	Status    int
	Header    map[string][]string
	Body      []byte
	Truncated bool
}

// Location returns the answer's Location header.
func (a *RobotsAnswer) Location() string {
	return strings.TrimSpace(http.Header(a.Header).Get("Location"))
}

// robotsEntry is a kept answer, or one being fetched (ready open).
type robotsEntry struct {
	ready chan struct{}
	limit int64
	ans   *RobotsAnswer
	err   error
}

var robotsCache = struct {
	sync.Mutex
	sessions map[uuid.UUID]map[string]*robotsEntry
}{sessions: map[uuid.UUID]map[string]*robotsEntry{}}

// FetchRobots GETs the robots.txt URL u on host once a session, with the
// session's probe client, paced like the other probes to the host, without
// following a redirect, and returns at most maxBytes of its body.
func FetchRobots(e *et.Event, host, u string, maxBytes int64) (*RobotsAnswer, error) {
	sess := e.Session
	for {
		robotsCache.Lock()
		urls, ok := robotsCache.sessions[sess.ID()]
		if !ok {
			urls = map[string]*robotsEntry{}
			robotsCache.sessions[sess.ID()] = urls
			id := sess.ID()
			context.AfterFunc(sess.Ctx(), func() {
				robotsCache.Lock()
				delete(robotsCache.sessions, id)
				robotsCache.Unlock()
			})
		}
		ent, kept := urls[u]
		if kept {
			robotsCache.Unlock()
			<-ent.ready
			switch {
			case ent.err != nil:
				return nil, ent.err
			case ent.ans.Truncated && maxBytes > ent.limit:
				// kept with a smaller limit than this asker's: ask again
				robotsCache.Lock()
				if urls[u] == ent {
					delete(urls, u)
				}
				robotsCache.Unlock()
				continue
			}
			return clip(ent.ans, maxBytes), nil
		}
		ent = &robotsEntry{ready: make(chan struct{}), limit: maxBytes}
		urls[u] = ent
		robotsCache.Unlock()

		ent.ans, ent.err = fetchRobots(e, host, u, maxBytes)
		if ent.err != nil {
			robotsCache.Lock()
			if urls[u] == ent {
				delete(urls, u)
			}
			robotsCache.Unlock()
		}
		close(ent.ready)
		if ent.err != nil {
			return nil, ent.err
		}
		return clip(ent.ans, maxBytes), nil
	}
}

// clip returns the answer with at most maxBytes of its body.
func clip(a *RobotsAnswer, maxBytes int64) *RobotsAnswer {
	if maxBytes <= 0 || int64(len(a.Body)) <= maxBytes {
		return a
	}
	c := *a
	c.Body, c.Truncated = a.Body[:maxBytes], true
	return &c
}

// fetchRobots sends the request.
func fetchRobots(e *et.Event, host, u string, maxBytes int64) (*RobotsAnswer, error) {
	if err := PaceProbe(e, host); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), amassnet.ActiveTimeout(e.Session.Ctx(), 15*time.Second))
	defer cancel()

	e.Session.NetSem().Acquire()
	start := time.Now()
	resp, err := amasshttp.RequestWebPage(ctx, NoRedirects(e.Session.Clients().Probe),
		&amasshttp.Request{URL: u, MaxBytes: maxBytes, Truncate: true})
	e.Session.NetSem().Release()
	RecordProbe(e, host, err, time.Since(start))
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, errors.New("no answer")
	}
	return &RobotsAnswer{Status: resp.StatusCode, Header: resp.Header, Body: []byte(resp.Body),
		Truncated: resp.Truncated}, nil
}

// ProbeRobots returns the body of the robots.txt at u on host when it
// answers 200, following a redirect where RedirectAllowed lets a probe go,
// at most MaxRedirects times, each hop read through FetchRobots. A body
// longer than maxBytes, and any other answer, is an answer without the
// file (ErrProbeAnswered), as for ProbeBody.
func ProbeRobots(e *et.Event, host, u string, maxBytes int64) ([]byte, error) {
	first, err := url.Parse(u)
	if err != nil {
		return nil, err
	}
	inScope := func(h string) bool { return HostInScope(e, h) }

	for hop := 0; ; hop++ {
		ans, err := FetchRobots(e, host, u, maxBytes)
		switch {
		case err != nil && hop > 0:
			// the host first asked answered; the one it named did not
			return nil, fmt.Errorf("redirected to %s: %v: %w", amasshttp.Scrub(u), err, ErrProbeAnswered)
		case err != nil:
			return nil, err
		case ans.Status == http.StatusOK && ans.Truncated:
			return nil, fmt.Errorf("%s: %v: %w", amasshttp.Scrub(u), amasshttp.ErrBodyTooLarge, ErrProbeAnswered)
		case ans.Status == http.StatusOK:
			return ans.Body, nil
		}

		next, err := url.Parse(RedirectLocation(u, &amasshttp.Response{StatusCode: ans.Status,
			Header: ans.Header}))
		if err != nil || hop >= MaxRedirects || !RedirectAllowed(first, next, inScope) {
			return nil, fmt.Errorf("%s: unexpected answer: %w", amasshttp.Scrub(u), ErrProbeAnswered)
		}
		host, u = strings.ToLower(next.Hostname()), next.String()
	}
}
