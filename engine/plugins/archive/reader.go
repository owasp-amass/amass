// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package archive

import (
	"context"
	"log/slog"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// archiveBudget bounds the reading of one domain in one archive: its pages,
// retries and waits.
const archiveBudget = 15 * time.Minute

// queuer takes an archive's work on a domain.
type queuer interface {
	Enqueue(sess et.Session, key, plugin, what string, work func(context.Context))
}

// newReader returns the lane one archive's queries are read in beside the
// pipeline, one domain at a time (support.BackgroundLane).
func newReader() queuer {
	return support.NewBackgroundLane("archive", archiveBudget)
}

// listed reports whether the configuration switches an archive's listing of
// a domain on. The listings are opt-in: the archives are keyless services
// that refuse or stall under load, and a run waits for what it has queued
// with them, so a listing runs only when the policy names the archive's own
// transformation (FQDN->Wayback, FQDN->CommonCrawl), never through
// FQDN->ALL.
func listed(sess et.Session, plugin string) bool {
	return sess.Config().NamesTransformation(string(oam.FQDN), plugin)
}

// enqueue queues the domain in e for the archive's work, which reports
// whether the archive answered. An archive is asked about a domain once in
// a run: one that did not answer leaves the domain unmarked, so the next
// run asks again, and this run does not wait for it.
func enqueue(q queuer, e *et.Event, plugin string, work func(context.Context, *et.Event) bool) {
	what := e.Entity.Asset.Key()
	q.Enqueue(e.Session, e.Entity.ID, plugin, what, func(ctx context.Context) {
		if !work(ctx, e) {
			e.Session.Log().Info("archive is left for the next run", "domain", what,
				slog.Group("plugin", "name", plugin, "handler", plugin+"-Handler"))
		}
	})
}
