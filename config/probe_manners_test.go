// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"testing"
)

func TestProbeHeaders(t *testing.T) {
	c := NewConfig()
	if h, err := c.ProbeHeaders(); err != nil || len(h) != 0 {
		t.Errorf("no headers gave %v, %v", h, err)
	}
	// as YAML and JSON give them
	c.SetOption(ProbeHeadersOption, map[string]any{"X-Bug-Bounty": "tester", "User-Agent": "tester/1"})
	if h, err := c.ProbeHeaders(); err != nil || h["X-Bug-Bounty"] != "tester" || len(h) != 2 {
		t.Errorf("ProbeHeaders = %v, %v", h, err)
	}

	for _, bad := range []any{"X-Bug-Bounty: tester", map[string]any{"X-Id": 7}, map[string]string{"X Id": "a"},
		map[string]string{"Host": "www.example.org"}, map[string]string{"content-length": "0"},
		map[string]string{"X-Id": ""}, map[string]string{"X-Id": "a\r\nX-Other: b"}} {
		c.SetOption(ProbeHeadersOption, bad)
		if h, err := c.ProbeHeaders(); err == nil {
			t.Errorf("%v gave %v and no error", bad, h)
		}
	}
}

func TestProbeRate(t *testing.T) {
	c := NewConfig()
	if n, err := c.ProbeRate(); err != nil || n != 0 {
		t.Errorf("no rate gave %v, %v", n, err)
	}
	for v, want := range map[any]float64{5: 5, 0.5: 0.5} {
		c.SetOption(ProbeRateOption, v)
		if n, err := c.ProbeRate(); err != nil || n != want {
			t.Errorf("ProbeRate(%v) = %v, %v", v, n, err)
		}
	}
	for _, bad := range []any{0, -1, "5"} {
		c.SetOption(ProbeRateOption, bad)
		if n, err := c.ProbeRate(); err == nil {
			t.Errorf("%v gave %v and no error", bad, n)
		}
	}
}
