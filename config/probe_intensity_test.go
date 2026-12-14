// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import "testing"

func TestProbeIntensity(t *testing.T) {
	var none *Config
	if got := none.ProbeIntensity(); got != DefaultProbeIntensity {
		t.Errorf("a nil config = %d", got)
	}
	c := NewConfig()
	for _, tc := range []struct {
		value any
		want  int
	}{
		{nil, DefaultProbeIntensity},
		{"high", DefaultProbeIntensity},
		{0, 0},
		{5, 5},
		{float64(7), 7},
		{-3, 0},
		{12, 9},
	} {
		if tc.value == nil {
			delete(c.Options, ProbeIntensityOption)
		} else {
			c.Options[ProbeIntensityOption] = tc.value
		}
		if got := c.ProbeIntensity(); got != tc.want {
			t.Errorf("probe_intensity %v = %d, want %d", tc.value, got, tc.want)
		}
	}
}
