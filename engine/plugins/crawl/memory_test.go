// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
)

// A host is claimed once in a session, each session has claims of its own,
// and what the plugin remembers of a session is forgotten when it ends.
func TestMemoryIsForgottenWithItsSession(t *testing.T) {
	c := NewCrawler().(*plugin)
	sess, other := plugintest.NewSession(t), plugintest.NewSession(t)
	e := &et.Event{Session: sess}

	if !c.begin(e, "www.example.com") || c.begin(e, "www.example.com") {
		t.Fatal("a host was not claimed exactly once in its session")
	}
	if !c.begin(&et.Event{Session: other}, "www.example.com") {
		t.Error("another session could not claim the same host")
	}
	c.end(e, "www.example.com", false)
	if !c.begin(e, "www.example.com") {
		t.Error("a host that answered nothing could not be claimed again")
	}

	sess.Kill()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		c.mu.Lock()
		n := len(c.sessions)
		_, kept := c.sessions[other.ID().String()]
		c.mu.Unlock()

		if n == 1 && kept {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d sessions are remembered after one of two ended", n)
		}
	}
}
