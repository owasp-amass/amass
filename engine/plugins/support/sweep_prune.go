// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"time"

	"github.com/google/uuid"
	dbt "github.com/owasp-amass/asset-db/types"
)

// sweepPruneQuiet is how long nothing may have been recorded on a dead
// address before it is removed while the session runs.
const sweepPruneQuiet = 5 * time.Minute

// pruneResult is what pruneDead did with a dead swept address.
type pruneResult int

const (
	// pruneKept: the address stays for good. Something else was recorded
	// about it, or the session did not store it.
	pruneKept pruneResult = iota
	// pruneRemoved: the address and its reverse DNS alias were removed.
	pruneRemoved
	// pruneWaits: the session still has work to do on the address or its
	// alias, so nothing was removed and it may be tried again.
	pruneWaits
)

// workPending reports whether the session still has work to do on the
// entity: it is in the backlog (work) and its work is not finished. Without
// work to ask, it has none.
func workPending(work SweepWork, ent *dbt.Entity) bool {
	return work != nil && !work.Finished(ent.ID)[ent.ID] && work.Has(ent)
}

// pruneDead removes a dead swept address, and its reverse DNS alias, when
// the session that started at since stored them and nothing else was
// recorded about them: the only relation to the address is its netblock's
// contains, the only ones from it are the ptr_record to an alias no answer
// was stored for and a geolocation, and no property was added to it since
// quietSince. Every asset is stored before it is investigated; this
// takes back the ones the sweep stored that turned out to be nothing.
// Nothing is removed while the session still has work to do on the address
// or its alias (work): a handler yet to run would look into an asset that
// is gone, and what it found would be lost. It reports what it did. The
// session's cached writes that involve what it removes are forgotten.
func pruneDead(ctx context.Context, db SweepDB, work SweepWork, session uuid.UUID, addr string,
	since, quietSince time.Time) pruneResult {
	ip := sweptAddress(ctx, db, addr)
	if ip == nil || ip.CreatedAt.Before(since) {
		return pruneKept
	}

	in, _ := db.IncomingEdges(ctx, ip, time.Time{})
	for _, e := range in {
		if e.Relation == nil || e.Relation.Label() != "contains" {
			return pruneKept
		}
	}

	waits := workPending(work, ip)
	var aliases []string
	out, _ := db.OutgoingEdges(ctx, ip, time.Time{})
	for _, e := range out {
		// where a geolocation source places any address says nothing of it
		if e.Relation != nil && e.Relation.Label() == "geolocation" {
			continue
		}
		if e.Relation == nil || e.Relation.Label() != "ptr_record" || e.ToEntity == nil {
			return pruneKept
		}
		if !unansweredAlias(ctx, db, e.ToEntity.ID, since) {
			return pruneKept
		}
		waits = waits || workPending(work, e.ToEntity)
		aliases = append(aliases, e.ToEntity.ID)
	}

	if tags, _ := db.FindEntityTags(ctx, ip, quietSince); len(tags) > 0 {
		return pruneKept
	}
	if waits {
		return pruneWaits
	}

	for _, id := range aliases {
		err := db.DeleteEntity(ctx, id)
		forgetEntity(session, id)
		if err != nil {
			return pruneKept
		}
	}
	err := db.DeleteEntity(ctx, ip.ID)
	forgetEntity(session, ip.ID)
	if err != nil {
		return pruneKept
	}
	return pruneRemoved
}

// unansweredAlias reports whether a reverse DNS alias was stored by the
// session that started at since and leads nowhere: no PTR answer was stored
// for it, and only its address relates to it.
func unansweredAlias(ctx context.Context, db SweepDB, id string, since time.Time) bool {
	alias, err := db.FindEntityById(ctx, id)
	if err != nil || alias == nil || alias.CreatedAt.Before(since) {
		return false
	}
	if out, _ := db.OutgoingEdges(ctx, alias, time.Time{}); len(out) > 0 {
		return false
	}
	in, _ := db.IncomingEdges(ctx, alias, time.Time{})
	return len(in) == 1
}
