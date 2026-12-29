// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"fmt"
	"log/slog"
	"runtime/debug"
)

// Guard is deferred, first, by work done for one item outside a handler: in
// a goroutine of its own, or in a background lane.
//
//	go func() {
//		defer et.Guard(sess, "reverse names")
//		…
//	}()
//
// The pipeline turns a handler's panic into the event's error, so a bug in
// one plugin fails that event. Nothing stands behind a goroutine: a panic
// there stops the engine and every session it runs, and most of what such
// work reads is what a server, a document, a registry or a client sent.
// Guard stops the panic, logs it with its stack as the pipeline does, and
// then calls after, with which the work gives whoever waits for it an
// answer.
//
// It is for work on one item, whose failure is that item's. A loop the
// engine cannot run without is not guarded: stopped quietly, it would leave
// an engine that runs and does nothing, where a panic stops the engine and
// is seen. Every go statement is one or the other, and says which
// (internal/testpolicy, TestGoroutinesSayWhatAPanicDoes).
func Guard(sess Session, what string, after ...func()) {
	p := recover()
	if p == nil {
		return
	}

	log := slog.Default()
	if sess != nil && sess.Log() != nil {
		log = sess.Log()
	}
	log.Error("work outside a handler panicked", "work", what, "error", fmt.Sprint(p), "stack", string(debug.Stack()))

	for _, f := range after {
		f()
	}
}
