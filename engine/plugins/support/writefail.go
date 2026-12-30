// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"errors"
	"strings"

	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/asset-db/repository/clean"
)

// refusedFrom begins the name of the write CreateAsset counts a refused
// value under, which ends with the plugin function.
const refusedFrom = "asset from "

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
	// a value the database refused was counted where it was refused
	// (CreateAsset), by the plugin function that tried to store it
	var refused *clean.Refused
	if errors.As(err, &refused) && !strings.HasPrefix(write, refusedFrom) {
		return
	}

	kind := writeErrorKind(err)
	if sess.Stats().NoteWriteFailure(write+": "+kind) == 1 {
		sess.Log().Warn("database write failed", "write", write, "kind", kind, "caller", pluginCaller(),
			"error", err.Error())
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
		sess.Stats().NoteLateWrite(pluginCaller())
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
