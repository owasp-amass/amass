// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package nominatim geocodes street addresses outside the United States with
// Nominatim, OpenStreetMap's geocoder (the US Census Bureau's geocoder covers
// the United States). OpenStreetMap's own server is a shared community
// service whose usage policy allows an application one request a second, asks
// it to name itself and to keep what it is told, and does not allow bulk
// geocoding: the engine sends it at most one request a second, whatever the
// number of enumerations, as OWASP-Amass, and asks about each address once,
// keeping its position as a GeoLocation (StreetAddress --geolocation-->
// GeoLocation). options.nominatim_url names a server of the user's own, which
// is asked faster.
//
// A position is kept only for an address with a house number that Nominatim
// finds at that number in the address's country; one it places in more than
// one spot is left without a position rather than given a doubtful one.
//
// The other way, a precise position (a photo's GPS position, see
// support.PrecisePosition) is given the street address Nominatim finds
// there, kept only when it has a house number within 50 meters of the
// position (StreetAddress --geolocation--> GeoLocation).
package nominatim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	afmt "github.com/owasp-amass/amass/v5/internal/afmt"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/contact"
	"golang.org/x/time/rate"
)

// agent names the collector, as Nominatim's usage policy asks.
var agent = amasshttp.Header{"User-Agent": {"OWASP-Amass/" + strings.TrimPrefix(afmt.Version, "v") +
	" (https://github.com/owasp-amass/amass)"}}

// samePlace is how far apart, in meters, two answers for one address may be
// and still be taken for one place.
const samePlace = 100.0

type plugin struct {
	name string
	// public paces OpenStreetMap's own server, own a server of the user's
	public *rate.Limiter
	own    *rate.Limiter
	source *et.Source
	log    *slog.Logger
}

// NewNominatim returns the Nominatim geocoder.
func NewNominatim() et.Plugin {
	return &plugin{
		name:   "Nominatim",
		public: rate.NewLimiter(rate.Every(time.Second), 1),
		own:    rate.NewLimiter(rate.Every(100*time.Millisecond), 1),
		source: &et.Source{Name: "Nominatim", Confidence: 80},
	}
}

func (p *plugin) Name() string { return p.name }

func (p *plugin) Start(r et.Registry) error {
	p.log = r.Log().WithGroup("plugin").With("name", p.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin:       p,
		Name:         p.name + "-StreetAddress",
		Position:     5,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.GeoLocation)},
		EventType:    oam.StreetAddress,
		Callback:     p.check,
	}); err != nil {
		return err
	}
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       p,
		Name:         p.name + "-GeoLocation",
		Position:     5,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.StreetAddress)},
		EventType:    oam.GeoLocation,
		Callback:     p.reverse,
	}); err != nil {
		return err
	}

	p.log.Info("Plugin started")
	return nil
}

func (p *plugin) Stop() { p.log.Info("Plugin stopped") }

func (p *plugin) check(e *et.Event) error {
	loc, ok := e.Entity.Asset.(*contact.StreetAddress)
	if !ok {
		return errors.New("failed to extract the StreetAddress asset")
	}
	country := strings.ToLower(support.CountryToAlpha2Code(strings.TrimSpace(loc.Country)))
	if support.USGeocoded(loc) || len(country) != 2 || strings.TrimSpace(loc.BuildingNumber) == "" ||
		strings.TrimSpace(loc.StreetName) == "" {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.StreetAddress), string(oam.GeoLocation), p.name)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 2*time.Minute)
	defer cancel()
	if support.GeoLocated(ctx, e.Session, e.Entity) ||
		support.AssetMonitoredWithinTTL(e.Session, e.Entity, p.source, since) {
		return nil
	}

	body, err := p.query(ctx, e, "/search", search(loc, country))
	if err != nil {
		// not marked as asked: the address is asked about again later
		e.Session.Log().Info("geocoder request failed", "error", err, slog.Group("plugin", "name", p.name))
		return nil
	}
	if lat, lon, ok := match(body, loc, country); ok {
		if support.StoreGeoLocation(ctx, e.Session, e.Entity, lat, lon, 0, p.source) != nil {
			e.Session.Log().Info("street address geocoded", "address", loc.Address,
				slog.Group("plugin", "name", p.name))
		}
	}
	support.MarkAssetMonitored(e.Session, e.Entity, p.source)
	return nil
}

// search is the structured query for the address: its number and street,
// city, province and postal code, in its country.
func search(loc *contact.StreetAddress, country string) url.Values {
	q := url.Values{}
	q.Set("street", strings.Join(strings.Fields(loc.BuildingNumber+" "+loc.StreetName), " "))
	for key, v := range map[string]string{"city": loc.City, "state": loc.Province, "postalcode": loc.PostalCode} {
		if v = strings.TrimSpace(v); v != "" {
			q.Set(key, v)
		}
	}
	q.Set("countrycodes", country)
	q.Set("format", "jsonv2")
	q.Set("addressdetails", "1")
	q.Set("limit", "5")
	return q
}

func (p *plugin) query(ctx context.Context, e *et.Event, path string, q url.Values) (string, error) {
	server := e.Session.Config().NominatimURL()
	lim := p.own
	if server == config.DefaultNominatimURL {
		lim = p.public
	}
	_ = support.WaitLimit(e.Session.Ctx(), lim)
	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	resp, err := amasshttp.RequestWebPage(ctx, e.Session.Clients().General, &amasshttp.Request{
		URL:    server + path + "?" + q.Encode(),
		Header: agent,
	})
	if err != nil {
		return "", err
	}
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("status %s", resp.Status)
	}
	return resp.Body, nil
}

// place is the part of one of Nominatim's answers read.
type place struct {
	Lat     string `json:"lat"`
	Lon     string `json:"lon"`
	Address struct {
		HouseNumber string `json:"house_number"`
		CountryCode string `json:"country_code"`
	} `json:"address"`
}

// match returns the position of the address: where Nominatim finds the
// address's house number in its country, when every such answer is one
// place.
func match(body string, loc *contact.StreetAddress, country string) (float64, float64, bool) {
	var places []place
	if err := json.Unmarshal([]byte(body), &places); err != nil {
		return 0, 0, false
	}

	var lat, lon float64
	found := false
	for _, pl := range places {
		if !support.SameBuildingNumber(pl.Address.HouseNumber, loc.BuildingNumber) ||
			!strings.EqualFold(pl.Address.CountryCode, country) {
			continue
		}
		la, err1 := strconv.ParseFloat(pl.Lat, 64)
		lo, err2 := strconv.ParseFloat(pl.Lon, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		if !found {
			lat, lon, found = la, lo, true
			continue
		}
		if meters(lat, lon, la, lo) > samePlace {
			return 0, 0, false
		}
	}
	return lat, lon, found
}

// meters is the distance between two points on the Earth's surface.
func meters(lat1, lon1, lat2, lon2 float64) float64 {
	const radius = 6371000.0
	rad := func(d float64) float64 { return d * math.Pi / 180 }
	dlat, dlon := rad(lat2-lat1), rad(lon2-lon1)
	a := math.Sin(dlat/2)*math.Sin(dlat/2) + math.Cos(rad(lat1))*math.Cos(rad(lat2))*math.Sin(dlon/2)*math.Sin(dlon/2)
	return 2 * radius * math.Asin(math.Sqrt(a))
}
