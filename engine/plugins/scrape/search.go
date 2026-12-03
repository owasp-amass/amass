// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scrape

import (
	"errors"
	"log/slog"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"golang.org/x/time/rate"
)

// search is a plugin that looks for the subdomain names of an in-scope
// registered domain in the result pages of one site. The sites differ in
// their name, how their pages are addressed, how many pages are read, where
// their handler stands, how often they may be asked and how far their
// answers are trusted; each has a constructor in a file of its own.
type search struct {
	name     string
	fmtstr   string
	position int
	pages    int
	// url gives the address of a page of the search for a domain name
	url     func(fmtstr string, page int, name string) string
	log     *slog.Logger
	rlimit  *rate.Limiter
	source  *et.Source
	summary *support.Tallies
}

// newSearch completes a site's plugin: one request every interval, the
// site as a source with the confidence, and the session summary.
func newSearch(s *search, every time.Duration, confidence int) *search {
	s.rlimit = rate.NewLimiter(rate.Every(every), 1)
	s.source = &et.Source{Name: s.name, Confidence: confidence}
	s.summary = newSearchSummary(&s.log)
	return s
}

func (s *search) Name() string {
	return s.name
}

func (s *search) Start(r et.Registry) error {
	s.log = r.Log().WithGroup("plugin").With("name", s.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       s,
		Name:         s.name + "-Handler",
		Position:     s.position,
		Exclusive:    true,
		MaxInstances: support.MidHandlerInstances,
		Transforms:   []string{string(oam.FQDN)},
		EventType:    oam.FQDN,
		Callback:     s.check,
	}); err != nil {
		return err
	}

	s.log.Info("Plugin started")
	return nil
}

func (s *search) Stop() {
	s.summary.FlushAll()
	s.log.Info("Plugin stopped")
}

func (s *search) check(e *et.Event) error {
	fqdn, ok := e.Entity.Asset.(*oamdns.FQDN)
	if !ok {
		return errors.New("failed to extract the FQDN asset")
	}

	if !support.HasSLDInScope(e) {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.FQDN), string(oam.FQDN), s.name)
	if err != nil {
		return err
	}

	var names []*dbt.Entity
	if !support.AssetMonitoredWithinTTL(e.Session, e.Entity, s.source, since) {
		names = append(names, s.query(e, fqdn.Name)...)
		support.MarkAssetMonitored(e.Session, e.Entity, s.source)
	}

	if len(names) > 0 {
		s.process(e, names)
	}
	return nil
}

func (s *search) query(e *et.Event, name string) []*dbt.Entity {
	return s.store(e, scrapePages(e, s.rlimit, s.pages, s.summary, func(i int) string {
		return s.url(s.fmtstr, i, name)
	}))
}

func (s *search) store(e *et.Event, names []string) []*dbt.Entity {
	return support.StoreFQDNsWithSource(e.Session, names, s.source, s.name, s.name+"-Handler")
}

func (s *search) process(e *et.Event, assets []*dbt.Entity) {
	support.ProcessFQDNsWithSource(e, assets, s.source)
}
