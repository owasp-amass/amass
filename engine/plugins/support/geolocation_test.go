// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import "testing"

func TestMeters(t *testing.T) {
	if d := Meters(45.5, -75.25, 45.5009, -75.25); d < 95 || d > 105 {
		t.Errorf("0.0009 degrees of latitude is %v m, want about 100", d)
	}
	if d := Meters(45.5, -75.25, 45.5, -75.25); d != 0 {
		t.Errorf("a point is %v m from itself", d)
	}
}
