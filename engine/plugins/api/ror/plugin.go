// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package ror reads an organization's record from the Research Organization
// Registry (ROR), the open registry of universities, research institutes,
// hospitals and funders. For an Organization whose name is a name of exactly
// one active ROR record (ROR's search for the name, then the name itself
// matched, since the search ranks records by any shared word), it stores the record's ROR ID and
// its Wikidata, ISNI and Crossref Funder IDs. When the configuration allows the
// scope to widen it also stores the record's websites and domains
// (Organization --website--> URL --domain--> FQDN) and its parent and child
// organizations (parent --subsidiary--> child), which are dispatched so
// they are investigated in turn: ROR's parent and child relationships are
// ones where the parent controls the child or the child is part of it, such as
// a university system and its campuses. Related, predecessor and successor
// organizations are not stored.
//
// The source is keyless and runs by default. ROR's data is CC0. Requests
// without a ROR client ID are limited to 50 in five minutes, so the collector
// asks at most once every six seconds.
package ror

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/afmt"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	"golang.org/x/time/rate"
)

// IDIdentifier is the Identifier type a ROR ID is stored as.
const IDIdentifier = "ror_id"

type ror struct {
	name   string
	api    string
	log    *slog.Logger
	rlimit *rate.Limiter
	source *et.Source
}

// NewROR returns the Research Organization Registry collector.
func NewROR() et.Plugin {
	return &ror{
		name:   "ROR",
		api:    "https://api.ror.org/v2",
		rlimit: rate.NewLimiter(rate.Every(6*time.Second), 1),
		// A curated registry, matched by name with ROR's own choice, but
		// not the organization's own word.
		source: &et.Source{Name: "ROR", Confidence: 85},
	}
}

func (p *ror) Name() string { return p.name }

func (p *ror) Start(r et.Registry) error {
	p.log = r.Log().WithGroup("plugin").With("name", p.name)

	name := p.name + "-Handler"
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       p,
		Name:         name,
		Position:     50,
		Exclusive:    false,
		MaxInstances: support.MinHandlerInstances,
		Transforms: []string{string(oam.Organization), string(oam.Identifier), string(oam.URL),
			string(oam.FQDN)},
		EventType: oam.Organization,
		Callback:  func(e *et.Event) error { return p.check(e, name) },
	}); err != nil {
		return err
	}

	p.log.Info("Plugin started")
	return nil
}

func (p *ror) Stop() { p.log.Info("Plugin stopped") }

func (p *ror) check(e *et.Event, handler string) error {
	o, ok := e.Entity.Asset.(*oamorg.Organization)
	if !ok || strings.TrimSpace(o.Name) == "" {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.Organization), string(oam.Identifier), p.name)
	if err != nil {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, p.source, since) {
		return nil
	}

	logged := slog.Group("plugin", "name", p.name, "handler", handler)
	var rec record
	var found bool
	for _, name := range org.SearchNames(e.Session, e.Entity) {
		r, ok, err := p.match(e, name)
		if err != nil {
			// not marked as checked: asked again later in this session and
			// by the next one
			e.Session.Log().Info("ROR search failed", "org", name, "error", err.Error(), logged)
			support.RetryHandler(e, handler, func(e *et.Event) error { return p.check(e, handler) })
			return nil
		}
		if ok {
			rec, found = r, true
			break
		}
	}
	support.MarkAssetMonitored(e.Session, e.Entity, p.source)
	if found {
		p.store(e, e.Entity, rec, logged)
	}
	return nil
}

// match searches ROR for name and returns the one active record known by
// it.
func (p *ror) match(e *et.Event, name string) (record, bool, error) {
	body, err := p.get(e, p.api+"/organizations?query="+url.QueryEscape(name))
	if err != nil {
		return record{}, false, err
	}
	r, ok := namedRecord(body, semantics.OrgNameKey, name)
	return r, ok, nil
}

// store records what the ROR record says of the organization.
func (p *ror) store(e *et.Event, orgent *dbt.Entity, rec record, logged slog.Attr) {
	_, _ = org.CreateOrgIdentifier(e.Session, orgent, IDIdentifier, rec.ID, p.source)
	for idType, v := range rec.externalIDs() {
		_, _ = org.CreateOrgIdentifier(e.Session, orgent, idType, v, p.source)
	}
	support.OrgEvidenceStored(e.Session, orgent)
	e.Session.Log().Info("ROR record matched", "org", orgent.Asset.(*oamorg.Organization).Name, "ror", rec.ID,
		"record", rec.DisplayName(), logged)

	// websites and other organizations widen what the run looks at
	if !e.Session.Config().Widens() {
		return
	}
	for _, site := range rec.Websites() {
		org.LinkWebsite(e.Session, orgent, site, support.URLHost(site), p.source)
	}
	for _, rel := range rec.Relations {
		switch strings.ToLower(rel.Type) {
		case "parent":
			p.storeRelative(e, orgent, rel, true, logged)
		case "child":
			p.storeRelative(e, orgent, rel, false, logged)
		}
	}
}

// storeRelative records a parent (parent --subsidiary--> the organization)
// or a child (the organization --subsidiary--> child) the record names,
// reusing the organization ROR's ID is already recorded for, and dispatches
// it.
func (p *ror) storeRelative(e *et.Event, orgent *dbt.Entity, rel relationship, parent bool, logged slog.Attr) {
	name := strings.TrimSpace(rel.Label)
	if name == "" || rel.ID == "" {
		return
	}
	other, err := org.FindOrgByIdentifier(e.Session, IDIdentifier, rel.ID, p.source)
	if err != nil || other == nil {
		if other, err = org.CreateOrgAsset(e.Session, nil, nil, &oamorg.Organization{Name: name},
			p.source); err != nil || other == nil {
			return
		}
		_, _ = org.CreateOrgIdentifier(e.Session, other, IDIdentifier, rel.ID, p.source)
	}
	if other.ID == orgent.ID {
		return
	}

	from, to := orgent, other
	if parent {
		from, to = other, orgent
	}
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()
	if _, err := support.Relate(ctx, e.Session, from, &oamgen.SimpleRelation{Name: "subsidiary"}, to,
		p.source); err != nil {
		return
	}
	e.Session.Log().Info("ROR relationship stored", "org", orgent.Asset.(*oamorg.Organization).Name,
		"relationship", strings.ToLower(rel.Type), "other", name, "ror", rel.ID, logged)
	org.DispatchOrg(e, other)
}

// agent names the collector to ROR, which asks API clients to identify
// themselves.
var agent = amasshttp.Header{"User-Agent": {"OWASP-Amass/" + strings.TrimPrefix(afmt.Version, "v") +
	" (https://github.com/owasp-amass/amass)"}}

// get returns the body of a 200 answer from ROR.
func (p *ror) get(e *et.Event, u string) ([]byte, error) {
	_ = support.WaitLimit(e.Session.Ctx(), p.rlimit)
	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
	defer cancel()
	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{URL: u, Header: agent})
	switch {
	case err != nil:
		return nil, err
	case resp == nil:
		return nil, errors.New("no answer")
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return []byte(resp.Body), nil
}
