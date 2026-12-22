// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
)

// What the cache holds for a session is dropped when the session ends, not
// kept until the cache is full; another session's writes are kept.
func TestWrittenCacheForgetsEndedSessions(t *testing.T) {
	ended, running := plugintest.NewSession(t), plugintest.NewSession(t)
	noteWrite(ended, "k", nil, time.Time{}, "1")
	noteWrite(running, "k", nil, time.Time{}, "1")

	ended.Kill()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, ok := recentWrite(ended.ID(), "k"); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the ended session's write is still cached")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, ok := recentWrite(running.ID(), "k"); !ok {
		t.Error("the running session's write was dropped")
	}

	written.Lock()
	defer written.Unlock()
	if written.watched[ended.ID()] {
		t.Error("the ended session is still watched")
	}
}
