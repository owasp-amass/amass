// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package net

import (
	"net/http"
)

// HeaderTransport wraps the round tripper of the client that probes targets'
// hosts, so each request to a host that to accepts carries the headers. They
// say who is testing, so a request to anyone else goes without them.
func HeaderTransport(base http.RoundTripper, headers map[string]string, to func(host string) bool) http.RoundTripper {
	if len(headers) == 0 {
		return base
	}
	return &headerTransport{base: base, headers: headers, to: to}
}

type headerTransport struct {
	base    http.RoundTripper
	headers map[string]string
	to      func(host string) bool
}

func (t *headerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.to(req.URL.Hostname()) {
		req = req.Clone(req.Context())
		for name, value := range t.headers {
			req.Header.Set(name, value)
		}
	}
	return t.base.RoundTrip(req)
}
