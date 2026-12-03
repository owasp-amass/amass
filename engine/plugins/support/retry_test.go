// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// A handler whose lookup keeps failing runs again after each wait and no
// more often; another asset has retries of its own; and the waiting retry
// is the session's background work.
func TestRetryHandlerRunsTheHandlerAgain(t *testing.T) {
	waits := lookupRetries
	lookupRetries = []time.Duration{20 * time.Millisecond, 20 * time.Millisecond}
	defer func() { lookupRetries = waits }()

	sess := plugintest.NewSession(t)
	e := &et.Event{Name: "example.com", Entity: sess.Asset(t, &oamdns.FQDN{Name: "example.com"}), Session: sess}

	var runs atomic.Int32
	var check func(*et.Event) error
	check = func(e *et.Event) error {
		runs.Add(1)
		// the lookup failed again
		RetryHandler(e, "Test-Plugin", check)
		return nil
	}

	if !RetryHandler(e, "Test-Plugin", check) {
		t.Fatal("the first retry was not queued")
	}
	if sess.Stats().Background() < 1 {
		t.Error("the waiting retry is not background work")
	}

	for deadline := time.Now().Add(5 * time.Second); runs.Load() < 2; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the handler ran %d times, want 2", runs.Load())
		}
	}
	time.Sleep(150 * time.Millisecond)
	if n := runs.Load(); n != 2 {
		t.Errorf("the handler ran %d times, want 2: one for each wait", n)
	}
	if RetryHandler(e, "Test-Plugin", check) {
		t.Error("a retry was queued after the last wait")
	}

	other := &et.Event{Name: "example.org", Entity: sess.Asset(t, &oamdns.FQDN{Name: "example.org"}), Session: sess}
	if !RetryHandler(other, "Test-Plugin", func(*et.Event) error { return nil }) {
		t.Error("another asset was refused a retry")
	}

	sess.Kill()
	if RetryHandler(e, "Other-Plugin", check) {
		t.Error("a retry was queued for a session that ended")
	}
}
