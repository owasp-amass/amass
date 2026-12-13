// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import "testing"

// A footprint drawing searches more assets than it draws, so that it can
// pick them evenly by type (lens.BalanceMatches).
func TestFootprintSearchesMoreThanItDraws(t *testing.T) {
	if vizSearchAssets < 4*vizMaxAssets {
		t.Errorf("searched %d for a drawing of %d: too few to pick from", vizSearchAssets, vizMaxAssets)
	}
}
