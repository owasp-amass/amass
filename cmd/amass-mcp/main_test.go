// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func TestRelayFlags(t *testing.T) {
	for _, tc := range []struct {
		args     []string
		endpoint string
		operator bool
		fails    bool
	}{
		{args: []string{"-config", "/.config/amass/config.yaml"}},
		{args: []string{"-relay", "http://127.0.0.1:8090/mcp"}, endpoint: "http://127.0.0.1:8090/mcp"},
		{args: []string{"--relay=http://127.0.0.1:8090/mcp", "-operator"}, endpoint: "http://127.0.0.1:8090/mcp",
			operator: true},
		{args: []string{"-relay", "127.0.0.1:8090"}, fails: true},
		{args: []string{"-relay", "http://127.0.0.1:8090/mcp", "-config", "x"}, fails: true},
		{args: []string{"-relay", "http://127.0.0.1:8090/mcp", "extra"}, fails: true},
	} {
		endpoint, operator, err := relayFlags(tc.args)
		if (err != nil) != tc.fails || endpoint != tc.endpoint || operator != tc.operator {
			t.Errorf("%v: %q %v %v", tc.args, endpoint, operator, err)
		}
	}
}
