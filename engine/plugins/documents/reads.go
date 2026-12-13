// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package documents

import (
	"sync"

	et "github.com/owasp-amass/amass/v5/engine/types"
)

// readSlots bounds how many documents one session reads at once: the
// session's options.document_reads. The handler may run up to
// config.MaxDocumentReads callbacks, and each waits here for one of its
// session's slots before it downloads and reads a document, so one run's
// setting does not change another's.
type readSlots struct {
	sess  et.Session
	slots chan struct{}
}

// sessionReads holds every live session's slots, keyed by session ID string.
var sessionReads sync.Map

// slotsFor returns the session's read slots, creating them on first use;
// the slots of sessions that are done are dropped then.
func slotsFor(sess et.Session) chan struct{} {
	id := sess.ID().String()
	if v, ok := sessionReads.Load(id); ok {
		return v.(*readSlots).slots
	}

	sessionReads.Range(func(k, v any) bool {
		if s := v.(*readSlots).sess; s != nil && s.Done() {
			sessionReads.Delete(k)
		}
		return true
	})

	r := &readSlots{sess: sess, slots: make(chan struct{}, sess.Config().DocumentReadLimit())}
	actual, _ := sessionReads.LoadOrStore(id, r)
	return actual.(*readSlots).slots
}

// acquireRead waits for one of the session's read slots and returns the
// function that gives it back. It returns false, holding nothing, when the
// session ends first.
func acquireRead(sess et.Session) (func(), bool) {
	slots := slotsFor(sess)
	select {
	case slots <- struct{}{}:
		return func() { <-slots }, true
	case <-sess.Ctx().Done():
		return nil, false
	}
}
