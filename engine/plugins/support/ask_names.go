// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"sync"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/net/pacer"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// nameRetries are the waits before a source of host names that failed is
// asked about a domain again in the same session. They are short: a
// domain's names are what the rest of the run works from.
var nameRetries = []time.Duration{30 * time.Second, 2 * time.Minute, 5 * time.Minute}

// askSession is the session a lookup is made with: its context tells of the
// requests that got no answer.
type askSession struct {
	et.Session
	ctx context.Context
}

func (s askSession) Ctx() context.Context { return s.ctx }

// AskNames has the source src, of the plugin named, look up the names of the
// event's domain, once in the source's TTL, and hands on what ask returns.
// A domain whose lookup failed does not count as looked up: the plugin's
// handler check runs again for it after nameRetries, unless nothing answers
// at the source, and the next run asks in any case. Until an answer comes
// the session names the source among those that gave none. ask must make its
// requests with the context of the event's session it is given.
func AskNames(e *et.Event, plugin string, src *et.Source, check func(*et.Event) error,
	ask func(*et.Event) []*dbt.Entity) error {
	since, err := TTLStartTime(e.Session.Config(), string(oam.FQDN), string(oam.FQDN), plugin)
	if err != nil {
		return err
	}
	if AssetMonitoredWithinTTL(e.Session, e.Entity, src, since) {
		return nil
	}

	var mu sync.Mutex
	var failed, down, off bool
	ctx := pacer.WithFailures(e.Session.Ctx(), func(f pacer.Failure) {
		mu.Lock()
		defer mu.Unlock()
		failed, down = true, f.Down
	})
	// a request the pacer put off is told to the handler's caller, which
	// calls the handler again once the source can be asked
	ctx = pacer.WithNotice(ctx, func(p *pacer.PutOff) {
		mu.Lock()
		off = true
		mu.Unlock()
		pacer.Notify(e.Session.Ctx(), p)
	})
	ev := *e
	ev.Session = askSession{Session: e.Session, ctx: ctx}
	names := ask(&ev)

	mu.Lock()
	missed, again := failed || off, failed && !down
	mu.Unlock()
	if missed {
		e.Session.Stats().NoteUnanswered(plugin)
		if again {
			retryHandler(e, plugin, check, nameRetries)
		}
	} else {
		e.Session.Stats().NoteAnswered(plugin)
		MarkAssetMonitored(e.Session, e.Entity, src)
	}
	if len(names) > 0 {
		ProcessFQDNsWithSource(e, names, src)
	}
	return nil
}
