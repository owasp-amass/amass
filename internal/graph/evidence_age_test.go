// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"testing"
	"time"
)

func TestStaleWindow(t *testing.T) {
	const day = 24 * time.Hour
	for _, tc := range []struct {
		days  int
		scale float64
		want  time.Duration
		ok    bool
	}{
		{60, 1, 60 * day, true},
		{60, 2, 120 * day, true},
		{180, 0.5, 90 * day, true},
		{0, 1, 0, false},
		{-1, 1, 0, false},
		{60, 0, 0, false},
	} {
		if got, ok := StaleWindow(tc.days, tc.scale); got != tc.want || ok != tc.ok {
			t.Errorf("StaleWindow(%d, %v) = %v, %v; want %v, %v", tc.days, tc.scale, got, ok, tc.want, tc.ok)
		}
	}

	for source, want := range map[string]bool{"amass-ai": true, "amass-ai:assistant": true, "RDAP": false, "": false} {
		if IsInferenceSource(source) != want {
			t.Errorf("IsInferenceSource(%q) = %v", source, !want)
		}
	}
}
