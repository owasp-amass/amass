// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attribution

import (
	"testing"
	"time"
)

// A pass waits for the signals to be still, or for the oldest to have
// waited a minute, and after a pass for four times its run: a busy
// enumeration over a large footprint does not keep attribution running
// back to back.
func TestPassesAreSpacedByTheirCost(t *testing.T) {
	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)
	tr := &tracker{p: &plugin{quiet: 5 * time.Second, maxWait: time.Minute}}

	// no pass yet: the quiet time decides
	tr.first, tr.last = now.Add(-2*time.Second), now.Add(-2*time.Second)
	if got := tr.nextWait(now); got != 3*time.Second {
		t.Errorf("before any pass: %v", got)
	}
	// a busy run that never goes quiet waits a minute at most
	tr.first, tr.last = now.Add(-58*time.Second), now
	if got := tr.nextWait(now); got != 2*time.Second {
		t.Errorf("busy, no pass yet: %v", got)
	}
	// an 8 s pass that just ended is followed by 32 s with none, busy or not
	tr.ended, tr.took = now, 8*time.Second
	tr.first, tr.last = now.Add(-58*time.Second), now
	if got := tr.nextWait(now); got != 32*time.Second {
		t.Errorf("after an 8 s pass: %v", got)
	}
	// a quick pass long ago leaves the quiet time to decide again
	tr.ended, tr.took = now.Add(-time.Minute), 200*time.Millisecond
	tr.first, tr.last = now.Add(-time.Second), now.Add(-time.Second)
	if got := tr.nextWait(now); got != 4*time.Second {
		t.Errorf("after a quick pass long ago: %v", got)
	}
}
