// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package nominatim

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/contact"
	"github.com/owasp-amass/open-asset-model/general"
)

// reverse gives a precise position the street address Nominatim finds
// there, when it has a house number within support.ReverseRadius.
func (p *plugin) reverse(e *et.Event) error {
	g, ok := e.Entity.Asset.(*contact.GeoLocation)
	if !ok {
		return errors.New("failed to extract the GeoLocation asset")
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.GeoLocation), string(oam.StreetAddress), p.name)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 2*time.Minute)
	defer cancel()
	if !support.PrecisePosition(ctx, e.Session, e.Entity) || support.Addressed(ctx, e.Session, e.Entity) ||
		support.AssetMonitoredWithinTTL(e.Session, e.Entity, p.source, since) {
		return nil
	}

	body, err := p.query(ctx, e, "/reverse", reverseQuery(g))
	if err != nil {
		// not marked as asked: the position is asked about again later
		e.Session.Log().Info("reverse geocoder request failed", "error", err, slog.Group("plugin", "name", p.name))
		return nil
	}
	if loc := nearAddress(body, g); loc != nil {
		if addr := p.storeAt(ctx, e, loc); addr != nil {
			e.Session.Log().Info("position given its street address", "address", loc.Address,
				slog.Group("plugin", "name", p.name))
			if e.Dispatcher != nil {
				_ = e.Dispatcher.DispatchEvent(&et.Event{Name: loc.Address, Entity: addr, Session: e.Session})
			}
		}
	}
	support.MarkAssetMonitored(e.Session, e.Entity, p.source)
	return nil
}

func reverseQuery(g *contact.GeoLocation) url.Values {
	q := url.Values{}
	q.Set("lat", strconv.FormatFloat(g.Latitude, 'f', 6, 64))
	q.Set("lon", strconv.FormatFloat(g.Longitude, 'f', 6, 64))
	q.Set("format", "jsonv2")
	q.Set("addressdetails", "1")
	// the building's own level
	q.Set("zoom", "18")
	return q
}

// reverseAnswer is the part of Nominatim's reverse answer read.
type reverseAnswer struct {
	Lat     string `json:"lat"`
	Lon     string `json:"lon"`
	Address struct {
		HouseNumber  string `json:"house_number"`
		Road         string `json:"road"`
		City         string `json:"city"`
		Town         string `json:"town"`
		Village      string `json:"village"`
		Hamlet       string `json:"hamlet"`
		Municipality string `json:"municipality"`
		State        string `json:"state"`
		Postcode     string `json:"postcode"`
		CountryCode  string `json:"country_code"`
	} `json:"address"`
}

// nearAddress returns the street address in Nominatim's reverse answer, when
// it has a house number, a street, a city and a country and lies within
// support.ReverseRadius of the position; otherwise nil.
func nearAddress(body string, g *contact.GeoLocation) *contact.StreetAddress {
	var a reverseAnswer
	if err := json.Unmarshal([]byte(body), &a); err != nil {
		return nil
	}
	lat, err1 := strconv.ParseFloat(a.Lat, 64)
	lon, err2 := strconv.ParseFloat(a.Lon, 64)
	if err1 != nil || err2 != nil || meters(g.Latitude, g.Longitude, lat, lon) > support.ReverseRadius {
		return nil
	}
	ad := a.Address
	city := firstOf(ad.City, ad.Town, ad.Village, ad.Hamlet, ad.Municipality)
	if strings.TrimSpace(ad.HouseNumber) == "" || strings.TrimSpace(ad.Road) == "" || city == "" ||
		len(strings.TrimSpace(ad.CountryCode)) != 2 {
		return nil
	}
	return support.NormalizeStreetAddress(&contact.StreetAddress{
		BuildingNumber: strings.TrimSpace(ad.HouseNumber),
		StreetName:     strings.TrimSpace(ad.Road),
		City:           city,
		Province:       strings.TrimSpace(ad.State),
		PostalCode:     strings.TrimSpace(ad.Postcode),
		Country:        strings.ToUpper(strings.TrimSpace(ad.CountryCode)),
	})
}

func firstOf(values ...string) string {
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

// storeAt stores the street address and links it to the position the event
// is about (StreetAddress --geolocation--> GeoLocation).
func (p *plugin) storeAt(ctx context.Context, e *et.Event, loc *contact.StreetAddress) *dbt.Entity {
	addr, err := support.CreateAsset(ctx, e.Session, loc, p.source)
	if err != nil || addr == nil {
		return nil
	}
	if _, err := support.Relate(ctx, e.Session, addr, &general.SimpleRelation{Name: "geolocation"}, e.Entity,
		p.source); err != nil {
		return nil
	}
	return addr
}
