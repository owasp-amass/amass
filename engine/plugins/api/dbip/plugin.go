// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package dbip places IP addresses at the city DB-IP's free IP to City Lite
// database puts them in, keeping each position as a GeoLocation
// (IPAddress --geolocation--> GeoLocation) with a city-wide uncertainty.
//
// The database is published monthly under the Creative Commons Attribution
// 4.0 licence: IP Geolocation by DB-IP (https://db-ip.com). The plugin
// downloads it into the Amass output directory the first time an address is
// to be placed, keeps it there, and downloads the next month's once it is
// published; addresses are looked up in the file, so no address is sent
// anywhere.
//
// The country the database names is kept too, as a property of the address
// (graph.GeoCountryProperty), so it can be checked against the other sources'.
// An address the database places only in a country, without a city, is left
// without a position: a country's middle is not where the address is.
package dbip

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"path/filepath"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/mmdb"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
	oam "github.com/owasp-amass/open-asset-model"
	oamnet "github.com/owasp-amass/open-asset-model/network"
)

type plugin struct {
	name   string
	source *et.Source
	log    *slog.Logger
	store  *store
}

// NewDBIP returns the DB-IP geolocation plugin.
func NewDBIP() et.Plugin {
	return &plugin{
		name:   "DB-IP",
		source: &et.Source{Name: "DB-IP", Confidence: 50},
		store:  newStore(),
	}
}

func (p *plugin) Name() string { return p.name }

func (p *plugin) Start(r et.Registry) error {
	p.log = r.Log().WithGroup("plugin").With("name", p.name)
	if p.store.dir == "" {
		outdir := config.OutputDirectory()
		if outdir == "" {
			return errors.New("failed to obtain the Amass output directory")
		}
		p.store.dir = filepath.Join(outdir, "dbip")
	}
	p.store.log = p.log

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       p,
		Name:         p.name + "-IPAddress",
		Position:     6,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.GeoLocation)},
		EventType:    oam.IPAddress,
		Callback:     p.check,
	}); err != nil {
		return err
	}

	p.log.Info("Plugin started")
	return nil
}

func (p *plugin) Stop() {
	p.store.close()
	p.log.Info("Plugin stopped")
}

func (p *plugin) check(e *et.Event) error {
	ip, ok := e.Entity.Asset.(*oamnet.IPAddress)
	if !ok {
		return errors.New("failed to extract the IPAddress asset")
	}
	if reserved, _ := amassnet.IsReservedAddress(ip.Address.String()); reserved {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.IPAddress), string(oam.GeoLocation), p.name)
	if err != nil {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, p.source, since) {
		return nil
	}

	// the first address waits for the database's download
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 15*time.Minute)
	defer cancel()
	db := p.store.reader(ctx, e.Session.Clients().Bulk)
	if db == nil {
		// not marked as asked: the address is placed once there is a database
		return nil
	}

	rec, _, found, err := db.Lookup(ip.Address)
	if err != nil {
		e.Session.Log().Info("DB-IP lookup failed", "error", err, slog.Group("plugin", "name", p.name))
		return nil
	}
	if found {
		if code, _ := mmdb.Path(rec, "country", "iso_code").(string); code != "" {
			support.StoreStatedCountry(ctx, e.Session, e.Entity, code, p.source)
		}
		if lat, lon, ok := cityPosition(rec); ok &&
			support.StoreGeoLocation(ctx, e.Session, e.Entity, lat, lon, support.CityUncertainty, p.source) != nil {
			e.Session.Log().Info("IP address placed in its city", "address", ip.Address.String(),
				slog.Group("plugin", "name", p.name))
		}
	}
	support.MarkAssetMonitored(e.Session, e.Entity, p.source)
	return nil
}

// cityPosition returns where a record places its city, when it names one.
func cityPosition(rec any) (float64, float64, bool) {
	city, _ := mmdb.Path(rec, "city", "names", "en").(string)
	lat, ok1 := mmdb.Path(rec, "location", "latitude").(float64)
	lon, ok2 := mmdb.Path(rec, "location", "longitude").(float64)
	if strings.TrimSpace(city) == "" || !ok1 || !ok2 || math.IsNaN(lat) || math.IsNaN(lon) {
		return 0, 0, false
	}
	return lat, lon, true
}
