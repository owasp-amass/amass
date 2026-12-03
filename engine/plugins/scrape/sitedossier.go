// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scrape

import (
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"golang.org/x/time/rate"
)

type siteDossier struct {
	name    string
	fmtstr  string
	log     *slog.Logger
	rlimit  *rate.Limiter
	source  *et.Source
	summary *support.Tallies
}

func NewSiteDossier() et.Plugin {
	limit := rate.Every(4 * time.Second)

	sd := &siteDossier{
		name:   "SiteDossier",
		fmtstr: "http://www.sitedossier.com/parentdomain/%s/%d",
		rlimit: rate.NewLimiter(limit, 1),
		source: &et.Source{
			Name:       "SiteDossier",
			Confidence: 60,
		},
	}
	sd.summary = newSearchSummary(&sd.log)
	return sd
}

func (sd *siteDossier) Name() string {
	return sd.name
}

func (sd *siteDossier) Start(r et.Registry) error {
	sd.log = r.Log().WithGroup("plugin").With("name", sd.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       sd,
		Name:         sd.name + "-Handler",
		Position:     37,
		Exclusive:    true,
		MaxInstances: support.MidHandlerInstances,
		Transforms:   []string{string(oam.FQDN)},
		EventType:    oam.FQDN,
		Callback:     sd.check,
	}); err != nil {
		return err
	}

	sd.log.Info("Plugin started")
	return nil
}

func (sd *siteDossier) Stop() {
	sd.summary.FlushAll()
	sd.log.Info("Plugin stopped")
}

func (sd *siteDossier) check(e *et.Event) error {
	fqdn, ok := e.Entity.Asset.(*oamdns.FQDN)
	if !ok {
		return errors.New("failed to extract the FQDN asset")
	}

	if !support.HasSLDInScope(e) {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.FQDN), string(oam.FQDN), sd.name)
	if err != nil {
		return err
	}

	var names []*dbt.Entity
	if !support.AssetMonitoredWithinTTL(e.Session, e.Entity, sd.source, since) {
		names = append(names, sd.query(e, fqdn.Name)...)
		support.MarkAssetMonitored(e.Session, e.Entity, sd.source)
	}

	if len(names) > 0 {
		sd.process(e, names)
	}
	return nil
}

func (sd *siteDossier) query(e *et.Event, name string) []*dbt.Entity {
	return sd.store(e, scrapePages(e, sd.rlimit, 19, sd.summary, func(i int) string {
		return fmt.Sprintf(sd.fmtstr, name, i)
	}))
}

func (sd *siteDossier) store(e *et.Event, names []string) []*dbt.Entity {
	return support.StoreFQDNsWithSource(e.Session, names, sd.source, sd.name, sd.name+"-Handler")
}

func (sd *siteDossier) process(e *et.Event, assets []*dbt.Entity) {
	support.ProcessFQDNsWithSource(e, assets, sd.source)
}
