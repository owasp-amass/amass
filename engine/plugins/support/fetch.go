// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	"golang.org/x/time/rate"
)

// fetchTimeout bounds one FetchBody request.
const fetchTimeout = 30 * time.Second

// FetchBody GETs a URL with the session's general client, after waiting on
// lim when it is set, and returns the body of a 200 answer. maxBytes, when
// positive, rejects a larger body without reading past it; otherwise the
// HTTP package's own limit applies.
func FetchBody(e *et.Event, u string, lim *rate.Limiter, maxBytes int) ([]byte, error) {
	return fetchBody(e, e.Session.Clients().General, u, lim, maxBytes)
}

// FetchDomainFile is FetchBody for a file a domain in scope publishes about
// itself at a well-known place (ads.txt, security.txt). A redirect is
// followed to a host in scope or admitted and, once, to another site that
// serves the file for the domain (DelegatedRedirects), as an active probe
// and so in active runs only; the file is the
// domain's either way, and a site the domain did not name is never asked.
func FetchDomainFile(e *et.Event, u string, lim *rate.Limiter, maxBytes int) ([]byte, error) {
	if err := PaceProbe(e, URLHost(u, "https")); err != nil {
		return nil, err
	}
	client := DelegatedRedirects(e.Session.Clients().Probe, func(host string) bool { return HostInScope(e, host) })
	return fetchBody(e, client, u, lim, maxBytes)
}

// BulkClient returns the session's client for a data source that takes long
// to start answering (a web archive's index of a whole domain, a search over
// every certificate): the Bulk client, which waits minutes, or the general
// client when the session has none.
func BulkClient(e *et.Event) *http.Client {
	if c := e.Session.Clients(); c.Bulk != nil {
		return c.Bulk
	}
	return e.Session.Clients().General
}

func fetchBody(e *et.Event, client *http.Client, u string, lim *rate.Limiter, maxBytes int) ([]byte, error) {
	if lim != nil {
		_ = WaitLimit(e.Session.Ctx(), lim)
	}
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), fetchTimeout)
	defer cancel()

	resp, err := amasshttp.RequestWebPage(ctx, client, &amasshttp.Request{URL: u, MaxBytes: int64(maxBytes)})
	if err != nil {
		if errors.Is(err, amasshttp.ErrBodyTooLarge) {
			err = fmt.Errorf("%s: %w", amasshttp.Scrub(u), err)
		}
		return nil, err
	}
	if resp == nil || resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: unexpected answer", amasshttp.Scrub(u))
	}
	return []byte(resp.Body), nil
}
