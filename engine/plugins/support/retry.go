// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"log/slog"
	"sync"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
)

// A collector whose lookup failed does not mark the asset as asked, so that
// the asset is asked about again. A later session does that. In the same
// session nothing does: the dispatcher gives a handler each asset once. So
// the collector queues its handler to run again for the asset after a wait
// (RetryHandler), beside the pipeline (BackgroundLane): the wait and the
// retry count as the session's background work, and the run does not end
// before them unless its other work has been done for longer than the
// background hold.

// lookupRetries are the waits before a failed lookup is tried again in the
// same session: three retries for a plugin and an asset, each counted from
// the failure before it.
var lookupRetries = []time.Duration{2 * time.Minute, 5 * time.Minute, 15 * time.Minute}

// lookupRetryBudget bounds one retried lookup, which keeps its own timeouts.
const lookupRetryBudget = 10 * time.Minute

var lookupRetryLane = NewBackgroundLane("lookup retry", lookupRetryBudget)

// lookupTries counts the retries queued, by session, plugin and asset.
var lookupTries = struct {
	mu sync.Mutex
	n  map[string]int
}{n: map[string]int{}}

// RetryHandler queues a collector's handler to run again for the event's
// asset later in the same session, because its lookup failed. The handler
// calls it where it leaves the asset unmarked. It reports whether a retry
// was queued: none is once the plugin has had its retries for the asset, or
// when the session has ended. check runs outside the pipeline, one retry at
// a time, and decides for itself what is left to ask.
func RetryHandler(e *et.Event, plugin string, check func(*et.Event) error) bool {
	return retryHandler(e, plugin, check, lookupRetries)
}

// retryHandler is RetryHandler with waits of its own.
func retryHandler(e *et.Event, plugin string, check func(*et.Event) error, waits []time.Duration) bool {
	if e == nil || e.Session == nil || e.Entity == nil || e.Session.Done() {
		return false
	}
	sess := e.Session
	key := plugin + "|" + e.Entity.ID
	counted := sess.ID().String() + "|" + key

	lookupTries.mu.Lock()
	n := lookupTries.n[counted]
	if n >= len(waits) {
		lookupTries.mu.Unlock()
		return false
	}
	lookupTries.n[counted] = n + 1
	lookupTries.mu.Unlock()
	if n == 0 {
		// forgotten with its session
		context.AfterFunc(sess.Ctx(), func() {
			lookupTries.mu.Lock()
			delete(lookupTries.n, counted)
			lookupTries.mu.Unlock()
		})
	}

	after := waits[n]
	what := e.Entity.Asset.Key()
	sess.Log().Info("failed lookup will be tried again", "asset", what, "type", string(e.Entity.Asset.AssetType()),
		"in", after.String(), "retry", n+1, slog.Group("plugin", "name", plugin))
	lookupRetryLane.EnqueueAfter(sess, "retry|"+key, plugin, what, after, func(context.Context) { _ = check(e) })
	return true
}
