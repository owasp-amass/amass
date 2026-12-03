// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import "testing"

func TestURLHost(t *testing.T) {
	for raw, want := range map[string]string{
		"https://WWW.Example.com/a?b=1": "www.example.com",
		" http://example.com:8080/ ":    "example.com",
		"git+https://example.com/x":     "example.com",
		"::not a url":                   "",
		"/just/a/path":                  "",
	} {
		if got := URLHost(raw); got != want {
			t.Errorf("URLHost(%q) = %q, want %q", raw, got, want)
		}
	}

	// with schemes, only a URL of one of them has a host
	if got := URLHost("HTTPS://example.com/", "http", "https"); got != "example.com" {
		t.Errorf("an https URL gave %q", got)
	}
	if got := URLHost("ftp://example.com/", "http", "https"); got != "" {
		t.Errorf("an ftp URL gave %q", got)
	}
}
