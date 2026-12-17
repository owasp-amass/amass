// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package overture

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/contact"
)

const (
	// minAreaPad and maxAreaPad bound, in degrees, how far around an
	// area's middle the address points are read: a postal code's area or a
	// city's, from its box.
	minAreaPad = 0.005
	maxAreaPad = 0.1
	// samePoint is how far apart, in meters, two points matching one
	// address may be and still be taken for one place.
	samePoint = 100.0
)

// forward places a street address no other geocoder placed at the one
// Overture address point with its house number and street in its area, and
// keeps the position (StreetAddress --geolocation--> GeoLocation). The area,
// the address's postal code or else its city, is asked of Nominatim once and
// is used only to choose what is read: it is never stored.
func (p *plugin) forward(e *et.Event) error {
	loc, ok := e.Entity.Asset.(*contact.StreetAddress)
	if !ok {
		return errors.New("failed to extract the StreetAddress asset")
	}
	country := strings.ToUpper(support.CountryToAlpha2Code(strings.TrimSpace(loc.Country)))
	if strings.TrimSpace(loc.BuildingNumber) == "" || strings.TrimSpace(loc.StreetName) == "" || len(country) != 2 ||
		(strings.TrimSpace(loc.PostalCode) == "" && strings.TrimSpace(loc.City) == "") {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.StreetAddress), string(oam.GeoLocation), p.name)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 10*time.Minute)
	defer cancel()
	if support.GeoLocated(ctx, e.Session, e.Entity) ||
		support.AssetMonitoredWithinTTL(e.Session, e.Entity, p.source, since) {
		return nil
	}

	lat, lon, pad, found, err := p.area(ctx, e, loc, country)
	if err == nil && found {
		var points []addressPoint
		if points, err = p.pointsNear(ctx, e, lat, lon, pad); err == nil {
			if plat, plon, ok := matchPoint(points, loc, country); ok &&
				support.StoreGeoLocation(ctx, e.Session, e.Entity, plat, plon, 0, p.source) != nil {
				e.Session.Log().Info("street address geocoded", "address", loc.Address,
					slog.Group("plugin", "name", p.name))
			}
		}
	}
	if err != nil && !errors.Is(err, errTooWide) {
		// not marked as asked: the address is looked at again later
		e.Session.Log().Info("Overture addresses could not be read", "error", err, slog.Group("plugin", "name", p.name))
		return nil
	}
	support.MarkAssetMonitored(e.Session, e.Entity, p.source)
	return nil
}

// area asks Nominatim where the address's postal code (or else its city)
// is, and returns the area's middle and how far around it to read.
func (p *plugin) area(ctx context.Context, e *et.Event, loc *contact.StreetAddress,
	country string) (float64, float64, float64, bool, error) {
	q := url.Values{}
	if pc := strings.TrimSpace(loc.PostalCode); pc != "" {
		q.Set("postalcode", pc)
	} else {
		q.Set("city", strings.TrimSpace(loc.City))
	}
	q.Set("countrycodes", strings.ToLower(country))
	q.Set("format", "jsonv2")
	q.Set("limit", "1")

	body, err := support.NominatimGet(ctx, e, "/search", q, p.public, p.own)
	if err != nil {
		return 0, 0, 0, false, err
	}
	var places []struct {
		Lat         string   `json:"lat"`
		Lon         string   `json:"lon"`
		BoundingBox []string `json:"boundingbox"`
	}
	if err := json.Unmarshal([]byte(body), &places); err != nil || len(places) == 0 {
		return 0, 0, 0, false, nil
	}
	pl := places[0]
	lat, err1 := strconv.ParseFloat(pl.Lat, 64)
	lon, err2 := strconv.ParseFloat(pl.Lon, 64)
	if err1 != nil || err2 != nil {
		return 0, 0, 0, false, nil
	}
	pad := minAreaPad
	if len(pl.BoundingBox) == 4 {
		// south, north, west, east
		var b [4]float64
		ok := true
		for i, v := range pl.BoundingBox {
			f, err := strconv.ParseFloat(v, 64)
			ok = ok && err == nil
			b[i] = f
		}
		if ok {
			pad = math.Max(pad, math.Max((b[1]-b[0])/2, (b[3]-b[2])/2))
		}
	}
	return lat, lon, math.Min(pad, maxAreaPad), true, nil
}

// matchPoint returns the position of the address point with the address's
// house number and street, in its country and postal code, when every such
// point is one place.
func matchPoint(points []addressPoint, loc *contact.StreetAddress, country string) (float64, float64, bool) {
	var lat, lon float64
	found := false
	for _, pt := range points {
		if pt.Country != country || !support.SameBuildingNumber(pt.Number, loc.BuildingNumber) ||
			!support.SameStreet(pt.Street, loc.StreetName, country) || !samePostcode(pt.Postcode, loc.PostalCode) {
			continue
		}
		if !found {
			lat, lon, found = pt.Lat, pt.Lon, true
			continue
		}
		if support.Meters(lat, lon, pt.Lat, pt.Lon) > samePoint {
			return 0, 0, false
		}
	}
	return lat, lon, found
}

// samePostcode reports whether two postal codes may be one: equal without
// spaces and case, a US ZIP+4 by its first five digits, or one of them
// unknown.
func samePostcode(a, b string) bool {
	norm := func(s string) string {
		s = strings.ToUpper(strings.Join(strings.Fields(s), ""))
		if len(s) == 10 && s[5] == '-' {
			s = s[:5]
		}
		return s
	}
	a, b = norm(a), norm(b)
	return a == "" || b == "" || a == b
}
