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
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	"golang.org/x/time/rate"
)

// fetchTimeout bounds one FetchBody request.
const fetchTimeout = 30 * time.Second

// FetchBody GETs a URL with the session's general client, after waiting on
// lim when it is set, and returns the body of a 200 answer. maxBytes, when
// positive, rejects a larger body.
func FetchBody(e *et.Event, u string, lim *rate.Limiter, maxBytes int) ([]byte, error) {
	if lim != nil {
		_ = WaitLimit(e.Session.Ctx(), lim)
	}
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), fetchTimeout)
	defer cancel()

	start := time.Now()
	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{URL: u})
	if err != nil {
		logFetchFailure(e, u, 0, err, time.Since(start))
		return nil, err
	}
	if resp == nil || resp.StatusCode != http.StatusOK {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		logFetchFailure(e, u, status, nil, time.Since(start))
		return nil, fmt.Errorf("%s: unexpected answer", u)
	}
	if maxBytes > 0 && len(resp.Body) > maxBytes {
		return nil, fmt.Errorf("%s: answer larger than %d bytes", u, maxBytes)
	}
	return []byte(resp.Body), nil
}

// logFetchFailure logs a FetchBody request that a source refused, failed or
// timed out, so a run's missing results can be traced to the source. A 404
// or 410 is an answer (nothing there) and is not logged. Only the host and
// path are logged: a query can carry an API key, and so can the error a
// failed request returns, which names the URL.
func logFetchFailure(e *et.Event, raw string, status int, err error, took time.Duration) {
	if status == http.StatusNotFound || status == http.StatusGone || e.Session.Done() {
		return
	}
	where := raw
	if u, perr := url.Parse(raw); perr == nil {
		where = u.Host + u.Path
	}
	attrs := []any{"source", limitCaller(), "url", where, "took", took.Round(time.Millisecond).String()}
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		attrs = append(attrs, "error", err.Error())
	} else {
		attrs = append(attrs, "status", status)
	}
	e.Session.Log().Info("source request failed", attrs...)
}
