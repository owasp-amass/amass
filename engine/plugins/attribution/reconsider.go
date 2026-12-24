// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attribution

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	dbt "github.com/owasp-amass/asset-db/types"
)

// identifyingLabels are the relations from an organization to what the
// duplicate search compares it by.
var identifyingLabels = []string{"id", "account", "website", "legal_address", "hq_address", "street_address"}

// reconsiderOverlap is read again with each read of the changes, for writes
// that were under way when the last was made.
const reconsiderOverlap = 5 * time.Second

// reconsider lets the incremental duplicate search compare again the
// organizations that are identified by more than when they were compared:
// a website or an identifier often arrives after the organization does, and
// two records of one organization may share nothing else. The store names
// what was written since the last pass, so only that is looked at. Where it
// cannot, each organization is compared once, and again when the run's work
// has drained.
func (t *tracker) reconsider(ctx context.Context, cr graph.ChangeReader) {
	t.mu.Lock()
	since := t.dupSince
	t.mu.Unlock()
	if !since.IsZero() {
		since = since.Add(-reconsiderOverlap)
	}

	ch, err := cr.GraphChanges(ctx, since)
	if err != nil {
		return
	}

	t.mu.Lock()
	t.dupSince = ch.Now
	changed := map[string]*dbt.Entity{}
	for _, id := range ch.IDs {
		if _, compared := t.dupProcessed[id]; compared && t.allOrgs[id] != nil {
			changed[id] = t.allOrgs[id]
		}
	}
	t.mu.Unlock()

	for id, o := range changed {
		now := t.identity(ctx, o)
		t.mu.Lock()
		if now != "" && now != t.dupProcessed[id] {
			delete(t.dupProcessed, id)
		}
		t.mu.Unlock()
	}
}

// noteIdentity records what identifies each organization about to be
// compared, for reconsider to tell when there is more.
func (t *tracker) noteIdentity(ctx context.Context, orgs []*dbt.Entity) {
	for _, o := range orgs {
		is := t.identity(ctx, o)
		t.mu.Lock()
		if _, compared := t.dupProcessed[o.ID]; compared {
			t.dupProcessed[o.ID] = is
		}
		t.mu.Unlock()
	}
}

// identity tells what identifies an organization: what its record holds, and
// the identifiers, accounts, websites, addresses and contact records it is
// related to. It is empty when the store could not be read.
func (t *tracker) identity(ctx context.Context, o *dbt.Entity) string {
	record, err := json.Marshal(o.Asset)
	if err != nil {
		return ""
	}

	parts := []string{string(record)}
	out, err := t.sess.DB().OutgoingEdges(ctx, o, time.Time{}, identifyingLabels...)
	if err != nil && ctx.Err() != nil {
		return ""
	}
	for _, e := range out {
		parts = append(parts, e.ID)
	}
	in, err := t.sess.DB().IncomingEdges(ctx, o, time.Time{}, "organization")
	if err != nil && ctx.Err() != nil {
		return ""
	}
	for _, e := range in {
		parts = append(parts, e.ID)
	}

	slices.Sort(parts[1:])
	return strings.Join(parts, " ")
}
