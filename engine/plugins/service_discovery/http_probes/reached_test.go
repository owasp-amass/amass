// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package http_probes

import (
	"context"
	"errors"
	"net"
	"net/url"
	"testing"

	amassnet "github.com/owasp-amass/amass/v5/internal/net"
)

// Only a port that took the connection and did not answer as a web server
// is handed on to be identified.
func TestReachedNonWeb(t *testing.T) {
	refused := &url.Error{Op: "Get", URL: "https://192.0.2.7:8443",
		Err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}}
	notTLS := &url.Error{Op: "Get", URL: "https://192.0.2.7:8443",
		Err: errors.New("tls: first record does not look like a TLS handshake")}
	silent := &url.Error{Op: "Get", URL: "https://192.0.2.7:8443",
		Err: errors.New("net/http: timeout awaiting response headers")}
	plainHTTP := &url.Error{Op: "Get", URL: "https://192.0.2.7:8000",
		Err: errors.New("http: server gave HTTP response to HTTPS client")}

	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"no error", nil, false},
		{"refused", refused, false},
		{"internal address", amassnet.ErrInternalAddress, false},
		{"stopped", context.Canceled, false},
		{"plain HTTP to HTTPS", plainHTTP, false},
		{"not TLS", notTLS, true},
		{"silent", silent, true},
	} {
		if got := reachedNonWeb(tc.err); got != tc.want {
			t.Errorf("%s: reachedNonWeb = %v, want %v", tc.name, got, tc.want)
		}
	}
}
