// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package pacer

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
)

// Failure is a data source request that got no usable answer: the host
// refused it for load, timed out or could not be reached. Down says that
// nothing answers at the host, which asking again soon does not change.
type Failure struct {
	Host string
	Down bool
}

type failureKey struct{}

// WithFailures returns ctx whose data source requests that fail are told to
// f, so the code that called for them learns of it even when the code that
// made them drops the error. An answer of any other kind, an error of the
// request's own (a 400, a denied key) included, is not a failure.
func WithFailures(ctx context.Context, f func(Failure)) context.Context {
	return context.WithValue(ctx, failureKey{}, f)
}

// fail tells the request's notice (WithFailures) that it failed. A request
// whose caller ran out of time for it failed; one whose caller stopped it
// says nothing.
func fail(ctx context.Context, host string, resp *http.Response, err error) {
	f, _ := ctx.Value(failureKey{}).(func(Failure))
	if f == nil || (err == nil && !refused(resp, nil)) || errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	var dns *net.DNSError
	down := err != nil && ((errors.As(err, &dns) && dns.IsNotFound) || strings.Contains(err.Error(), "connection refused"))
	f(Failure{Host: host, Down: down})
}
