// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"log/slog"
	"time"

	oam "github.com/owasp-amass/open-asset-model"
)

// Why a session ended, for its closing log line.
const (
	endByClient   = "its client ended it"
	endNoWorkLeft = "its job had no work left"
	endJobEnded   = "its job ended"
	endShutdown   = "the engine is shutting down"
	endSetup      = "it could not be set up"
)

// noteEnd records why the session is about to end. The first reason
// recorded stands.
func (s *Session) noteEnd(reason string) {
	s.endReason.CompareAndSwap(nil, &reason)
}

// endFor records why the session ends, and ends it.
func (s *Session) endFor(reason string) {
	s.noteEnd(reason)
	s.Kill()
}

// logEnd writes the session's closing line: why it ended, how long it ran,
// whether the work it had was finished, and how many assets of each type it
// worked through. A client that ends a session does not say why, so
// "finished" is what tells a completed run from one that was stopped or
// timed out.
func (s *Session) logEnd() {
	if s.log == nil {
		return
	}

	reason := "not recorded"
	if r := s.endReason.Load(); r != nil {
		reason = *r
	}

	var completed, total int
	var handled []any
	if s.backlog != nil && s.stats != nil {
		s.calculateStats()
		s.stats.RLock()
		completed, total = s.stats.WorkItemsCompleted, s.stats.WorkItemsTotal
		s.stats.RUnlock()

		for _, atype := range oam.AssetList {
			if _, _, done, err := s.backlog.Counts(atype); err == nil && done > 0 {
				handled = append(handled, string(atype), done)
			}
		}
	}

	attrs := []any{"reason", reason, "ran", time.Since(s.start).Round(time.Second).String(),
		"finished", total > 0 && completed >= total,
		"work_items_completed", completed, "work_items_total", total}
	if len(handled) > 0 {
		attrs = append(attrs, slog.Group("handled", handled...))
	}
	s.log.Info("Session ended", attrs...)
}
