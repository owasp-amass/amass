// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package amass_engine

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// The profiler answers a client on this host, and neither a page of another
// site nor a name that only points at this host.
func TestProfilerAnswersThisHostOnly(t *testing.T) {
	for _, tt := range []struct {
		host, origin string
		want         int
	}{
		{"127.0.0.1:6060", "", http.StatusOK},
		{"localhost:6060", "", http.StatusOK},
		{"[::1]:6060", "", http.StatusOK},
		{"rebind.example.com:6060", "", http.StatusForbidden},
		{"127.0.0.1:6060", "https://www.example.com", http.StatusForbidden},
	} {
		req := httptest.NewRequest(http.MethodGet, "/debug/pprof/cmdline", nil)
		req.Host = tt.host
		if tt.origin != "" {
			req.Header.Set("Origin", tt.origin)
		}
		rec := httptest.NewRecorder()
		profiler().ServeHTTP(rec, req)
		if rec.Code != tt.want {
			t.Errorf("host %s, origin %q: status %d, want %d", tt.host, tt.origin, rec.Code, tt.want)
		}
	}
}
