// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package http

import (
	"io"
	"net/http"
)

// LimitBodies returns a round tripper that ends every response body rt
// returns at max bytes. It is for a client library that reads an answer
// whole (RequestWebPage has a limit of its own): whoever answers decides
// how much it sends, and a longer answer then reaches the library cut
// short, which its decoder reports as an error.
func LimitBodies(rt http.RoundTripper, max int64) http.RoundTripper {
	return limitedBodies{rt: rt, max: max}
}

type limitedBodies struct {
	rt  http.RoundTripper
	max int64
}

func (l limitedBodies) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := l.rt.RoundTrip(req)
	if err != nil || resp == nil || resp.Body == nil {
		return resp, err
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.LimitReader(resp.Body, l.max), resp.Body}
	return resp, nil
}
