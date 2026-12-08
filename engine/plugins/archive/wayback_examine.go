// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package archive

import (
	"context"
	"errors"
	"log/slog"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"golang.org/x/net/publicsuffix"
)

// examineMonitor marks a candidate whose archived homepage was read, apart
// from the archive's own collection, so a candidate later admitted is still
// collected in full.
var examineMonitor = &et.Source{Name: "Wayback-Examine", Confidence: 80}

// registerExamine registers the handler that reads the archived homepage of
// a related-domain candidate left for review (et.StandingExamined). It asks
// the web archive, never the candidate's own servers, and stores what the
// homepage links to and the analytics identifiers it carries, the way the
// organization's own archived homepage is stored, so the related-domains
// lens can see whether the candidate's site links back to the organization's
// (links-to-organization) or shares its analytics.
func (w *wayback) registerExamine(r et.Registry) error {
	return r.RegisterHandler(&et.Handler{
		Plugin:       w,
		Name:         w.name + "-Examine-Handler",
		Position:     40,
		MaxInstances: 1,
		Examines:     true,
		Transforms:   []string{string(oam.URL)},
		EventType:    oam.FQDN,
		Callback:     w.checkCandidate,
	})
}

func (w *wayback) checkCandidate(e *et.Event) error {
	fqdn, ok := e.Entity.Asset.(*oamdns.FQDN)
	if !ok {
		return errors.New("failed to extract the FQDN asset")
	}
	// only the registered domain of a candidate under examination
	if e.Session.Scope().Standing(fqdn) != et.StandingExamined {
		return nil
	}
	if reg, err := publicsuffix.EffectiveTLDPlusOne(fqdn.Name); err != nil || reg != fqdn.Name {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.FQDN), string(oam.FQDN), w.name)
	if err != nil {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, examineMonitor, since) {
		return nil
	}
	support.MarkAssetMonitored(e.Session, e.Entity, examineMonitor)

	w.queue.Enqueue(e.Session, "examine:"+fqdn.Name, w.name, fqdn.Name, func(ctx context.Context) {
		if n := w.analytics(ctx, e, fqdn.Name); n > 0 {
			e.Session.Log().Info("archived analytics identifiers of a candidate stored", "domain", fqdn.Name,
				"count", n, slog.Group("plugin", "name", w.name, "handler", w.name+"-Examine-Handler"))
		}
	})
	return nil
}
