// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"time"

	oam "github.com/owasp-amass/open-asset-model"
)

func (s *Session) updateStats() {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()

	for {
		select {
		case <-s.done:
			return
		case <-tick.C:
			s.calculateStats()
		}
	}
}

// statsCountsTimeout bounds each read of the backlog's counts for the
// session's stats. It is longer than the dispatcher's, since a busy
// database can keep the read waiting behind the plugins' reads.
const statsCountsTimeout = 10 * time.Second

// calculateStats counts the session's work items. When a kind's count
// cannot be read, the stats keep their last values: counting the rest alone
// would make the session look finished (zero of zero) to the run's watcher
// and to the plugins that wait for the other work to drain.
func (s *Session) calculateStats() {
	var completed, total int

	for _, atype := range oam.AssetList {
		queued, leased, done, err := s.backlog.countsWithin(atype, statsCountsTimeout)
		if err != nil {
			if !s.statsFailing.Swap(true) && s.log != nil {
				s.log.Warn("The work item counts could not be read; the session keeps its last counts",
					"asset_type", string(atype), "error", err.Error())
			}
			return
		}
		comp := int(done)
		completed += comp
		total += comp + int(queued) + int(leased)
	}
	if s.statsFailing.Swap(false) && s.log != nil {
		s.log.Info("The work item counts are read again")
	}

	ss := s.stats
	// the job's other workers' background work is the job's too
	background, done := ss.Background()+s.othersBackground(), ss.BackgroundDone()
	ss.Lock()
	ss.WorkItemsTotal = total + background + done
	ss.WorkItemsCompleted = completed + done
	ss.Unlock()
}
