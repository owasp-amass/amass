// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package ipeds reads a US college's record from the Department of
// Education's IPEDS institutional directory: for an Organization known by
// the name of exactly one current institution, it stores the institution's
// IPEDS unit ID, EIN, UEI and OPE ID, and, when the scope may widen, the web
// addresses the institution reports (its home page and its admissions,
// financial aid, athletics and other offices' pages, each marked as an office's
// page) as its websites and the
// system it belongs to as the system --subsidiary--> the institution, which is
// dispatched. The institution reports these to the Department itself.
//
// The source is keyless and runs by default; the directory is public domain.
// It is one ZIP file per collection year, downloaded when an organization is
// first looked up and kept for a month (see semantics/ipeds_directory.json).
package ipeds

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

type ipeds struct {
	name   string
	dir    string
	log    *slog.Logger
	source *et.Source
	now    func() time.Time

	// the directory read from the copy at path, last modified at loadedAt
	mu       sync.Mutex
	dirData  *directory
	path     string
	loadedAt int64
}

// NewIPEDS returns the IPEDS institutional directory collector.
func NewIPEDS() et.Plugin {
	return &ipeds{
		name: "IPEDS",
		dir:  filepath.Join(os.TempDir(), "amass-ipeds"),
		// the institution's own report to its regulator, matched by name
		source: &et.Source{Name: "IPEDS", Confidence: 90},
		now:    time.Now,
	}
}

func (p *ipeds) Name() string { return p.name }

func (p *ipeds) Start(r et.Registry) error {
	p.log = r.Log().WithGroup("plugin").With("name", p.name)

	name := p.name + "-Handler"
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       p,
		Name:         name,
		Position:     50,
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

func (p *ipeds) Stop() { p.log.Info("Plugin stopped") }

func (p *ipeds) check(e *et.Event, handler string) error {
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
	d, err := p.directory(e)
	if err != nil {
		e.Session.Log().Info("the IPEDS directory could not be read", "error", err.Error(), logged)
		return nil
	}
	support.MarkAssetMonitored(e.Session, e.Entity, p.source)
	for _, name := range org.SearchNames(e.Session, e.Entity) {
		if in := d.lookup(name); in != nil {
			p.store(e, e.Entity, in, logged)
			return nil
		}
	}
	return nil
}

// store records what the directory says of the institution.
func (p *ipeds) store(e *et.Event, orgent *dbt.Entity, in *institution, logged slog.Attr) {
	for idType, v := range in.Identifiers {
		if idType == "EIN" {
			if v = normEIN(v); v == "" {
				continue
			}
		}
		if idType == org.UEIIdentifier {
			v = strings.ToUpper(v)
		}
		_, _ = org.CreateOrgIdentifier(e.Session, orgent, idType, v, p.source)
	}
	support.OrgEvidenceStored(e.Session, orgent)
	e.Session.Log().Info("IPEDS institution matched", "org", orgent.Asset.(*oamorg.Organization).Name,
		"institution", in.Name, "unitid", in.Identifiers["ipeds_unitid"], logged)

	if !e.Session.Config().Widens() {
		return
	}
	// the home page is the institution's website; each office's page is
	// marked as a page, which only corroborates a domain
	for _, u := range in.URLs {
		org.LinkWebsitePage(e.Session, orgent, u, support.URLHost(u), in.Pages[u], p.source)
	}
	p.storeSystem(e, orgent, in, logged)
}

// storeSystem records the system the institution belongs to as the system
// --subsidiary--> the institution, reusing the system the directory's code
// is already recorded for, and dispatches it.
func (p *ipeds) storeSystem(e *et.Event, orgent *dbt.Entity, in *institution, logged slog.Attr) {
	r := loadRules()
	if in.SystemName == "" {
		return
	}
	var sys *dbt.Entity
	if in.SystemCode != "" {
		sys, _ = org.FindOrgByIdentifier(e.Session, r.SystemIdentifier, in.SystemCode, p.source)
	}
	if sys == nil {
		var err error
		if sys, err = org.CreateOrgAsset(e.Session, nil, nil, &oamorg.Organization{Name: in.SystemName},
			p.source); err != nil || sys == nil {
			return
		}
		if in.SystemCode != "" {
			_, _ = org.CreateOrgIdentifier(e.Session, sys, r.SystemIdentifier, in.SystemCode, p.source)
		}
	}
	if sys.ID == orgent.ID {
		return
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()
	if _, err := support.Relate(ctx, e.Session, sys, &oamgen.SimpleRelation{Name: "subsidiary"}, orgent,
		p.source); err != nil {
		return
	}
	e.Session.Log().Info("IPEDS system stored", "org", orgent.Asset.(*oamorg.Organization).Name,
		"system", in.SystemName, logged)
	org.DispatchOrg(e, sys)
}

// directory returns the newest directory that can be had, downloading it
// when there is no copy or it is older than the refresh time, and reading
// it again when the copy changed.
func (p *ipeds) directory(e *et.Event) (*directory, error) {
	r := loadRules()
	if err := os.MkdirAll(p.dir, 0o755); err != nil {
		return nil, err
	}
	ttl := time.Duration(r.RefreshDays) * 24 * time.Hour

	p.mu.Lock()
	defer p.mu.Unlock()
	// a copy read within the refresh time is used without asking for a
	// newer year again
	if p.dirData != nil {
		if fi, err := os.Stat(p.path); err == nil && fi.ModTime().UnixNano() == p.loadedAt &&
			time.Since(fi.ModTime()) < ttl {
			return p.dirData, nil
		}
	}
	path := ""
	for y := p.now().Year() - 1; y >= p.now().Year()-r.YearsBack; y-- {
		candidate := filepath.Join(p.dir, "HD"+strconv.Itoa(y)+".zip")
		u := strings.ReplaceAll(r.DataURL, "{year}", strconv.Itoa(y))
		if err := support.CachedDownload(e, u, candidate, ttl, 10*time.Minute, r.MaxBytes); err != nil {
			e.Session.Log().Debug("IPEDS directory not refreshed", "year", y, "error", err.Error(), "plugin", p.name)
		}
		if fi, err := os.Stat(candidate); err == nil && fi.Size() > 0 {
			path = candidate
			break
		}
	}
	if path == "" {
		return nil, errors.New("no copy of the IPEDS directory")
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if p.dirData != nil && path == p.path && fi.ModTime().UnixNano() == p.loadedAt {
		return p.dirData, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	d, err := readDirectory(data, r.MaxBytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	p.dirData, p.path, p.loadedAt = d, path, fi.ModTime().UnixNano()
	return d, nil
}

// normEIN writes an EIN as the other collectors store it, NN-NNNNNNN, or ""
// for what is no EIN.
func normEIN(s string) string {
	var d strings.Builder
	for _, c := range s {
		if c >= '0' && c <= '9' {
			d.WriteRune(c)
		}
	}
	v := d.String()
	if len(v) == 0 || len(v) > 9 {
		return ""
	}
	v = strings.Repeat("0", 9-len(v)) + v
	return v[:2] + "-" + v[2:]
}
