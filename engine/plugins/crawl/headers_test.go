// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"reflect"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/semantics"
)

func TestKeptHeaders(t *testing.T) {
	got := keptHeaders(map[string][]string{
		"date":           {"Mon, 30 Nov 2026 22:00:00 GMT"},
		"Cf-Ray":         {"8f3a1b2c3d4e5f60-EWR"},
		"server":         {"nginx"},
		"Content-Length": {"5120"},
		"Set-Cookie": {
			"sid=a1b2c3; Path=/; Expires=Tue, 01 Dec 2026 22:00:00 GMT; Secure; HttpOnly; SameSite=Lax",
			"csrf=zz; Path=/",
			"=novalue",
		},
		"Content-Security-Policy": {"script-src 'self' 'nonce-r4nd0m'; object-src 'none'"},
		"X-Frame-Options":         {"DENY"},
	}, semantics.Crawler().VolatileHeaderSet())

	want := map[string][]string{
		"Server":                  {"nginx"},
		"Set-Cookie":              {"csrf; Path=/", "sid; Path=/; Secure; HttpOnly; SameSite=Lax"},
		"Content-Security-Policy": {"script-src 'self' 'nonce'; object-src 'none'"},
		"X-Frame-Options":         {"DENY"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("kept headers = %v, want %v", got, want)
	}
}
