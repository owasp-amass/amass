// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"fmt"
	"log/slog"
	"runtime/debug"

	et "github.com/owasp-amass/amass/v5/engine/types"
)

// Guard is deferred, first, by work a plugin does outside its handler: in
// a goroutine it starts, or in a background lane.
//
//	go func() {
//		defer support.Guard(sess, "reverse names")
//		…
//	}()
//
// The pipeline turns a handler's panic into the event's error, so a bug in
// one plugin fails that event. Nothing stands behind a goroutine: a panic
// there stops the engine and every session it runs, and most of what such
// work reads is what a server, a document or a registry sent. Guard stops
// the panic, logs it with its stack as the pipeline does, and then calls
// after, with which the work gives whoever waits for it an answer.
//
// The plugins' tests hold every go statement under engine/plugins to this
// (TestGoroutinesAreGuarded).
func Guard(sess et.Session, what string, after ...func()) {
	p := recover()
	if p == nil {
		return
	}

	log := slog.Default()
	if sess != nil && sess.Log() != nil {
		log = sess.Log()
	}
	log.Error("plugin work panicked", "work", what, "error", fmt.Sprint(p), "stack", string(debug.Stack()))

	for _, f := range after {
		f()
	}
}
