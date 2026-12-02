// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"errors"
	"runtime"
	"strings"

	et "github.com/owasp-amass/amass/v5/engine/types"
)

// WriteFailed records that a database write of the session failed, so a
// failure leaves a trace even where the caller goes on without what it
// tried to store: the session counts it by kind (et.SessionStats), the first
// of each kind is logged as a warning, and the session's last log lines give
// the counts. write names what was being written, such as "asset" or
// "relation". A write that was cut off because the session ended is not a
// failure.
func WriteFailed(sess et.Session, write string, err error) {
	if err == nil || sess == nil {
		return
	}
	if errors.Is(err, context.Canceled) && sess.Done() {
		return
	}

	kind := writeErrorKind(err)
	if sess.Stats().NoteWriteFailure(write+": "+kind) == 1 {
		sess.Log().Warn("database write failed", "write", write, "kind", kind, "caller", writeCaller(),
			"error", err.Error())
	}
}

// writeCaller names the plugin function that made the write: the first
// function on the stack under engine/plugins that is not one of this
// package's helpers, or "".
func writeCaller() string {
	const plugins = "/engine/plugins/"

	pcs := make([]uintptr, 16)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(3, pcs)])
	for {
		f, more := frames.Next()
		if i := strings.Index(f.Function, plugins); i >= 0 {
			if name := f.Function[i+len(plugins):]; !strings.HasPrefix(name, "support.") {
				return name
			}
		}
		if !more {
			return ""
		}
	}
}

// writeFailedFor is WriteFailed for a write that involves the entities with
// the ids. A write that reaches an entity the session itself removed is not
// a failure of the database: the session stores a swept address before it
// looks into it and removes the ones nothing answered for, and a slower
// lookup of such an address may still be on its way. Those are counted by
// the plugin function that made them (et.SessionStats.NoteLateWrite) and
// reported when the session ends.
func writeFailedFor(sess et.Session, write string, err error, ids ...string) {
	if err == nil || sess == nil {
		return
	}
	if entityRemoved(sess.ID(), ids...) {
		sess.Stats().NoteLateWrite(writeCaller())
		return
	}
	WriteFailed(sess, write, err)
}

// maxWriteErrorKind bounds the text that names a kind of write error.
const maxWriteErrorKind = 100

// writeErrorKind names the kind of error a write failed with, so errors
// that differ only in the values they mention count as one: a timeout, or
// the error's text up to its first quoted value, with each number written
// as N.
func writeErrorKind(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	case errors.Is(err, context.Canceled):
		return "canceled"
	}

	var b strings.Builder
	digits := false
	for _, r := range err.Error() {
		if r == '"' || r == '\'' || r == '`' || b.Len() >= maxWriteErrorKind {
			break
		}
		if r >= '0' && r <= '9' {
			if !digits {
				b.WriteByte('N')
			}
			digits = true
			continue
		}
		digits = false
		b.WriteRune(r)
	}
	if kind := strings.TrimSpace(b.String()); kind != "" {
		return kind
	}
	return "error"
}
