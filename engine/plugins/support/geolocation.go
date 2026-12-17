// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"math"
	"strings"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdb "github.com/owasp-amass/amass/v5/internal/db"
	"github.com/owasp-amass/amass/v5/internal/graph"
	dbt "github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/contact"
	oamfile "github.com/owasp-amass/open-asset-model/file"
	"github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

// usGeocoded are the countries and areas, by their ISO 3166-1 alpha-2 codes,
// that the US Census Bureau's geocoder covers: the United States, Puerto
// Rico and the US island areas.
var usGeocoded = map[string]bool{"US": true, "PR": true, "GU": true, "VI": true, "AS": true, "MP": true}

// USGeocoded reports whether a stored address is in a country or area the US
// Census Bureau's geocoder covers. A stored address names its country by its
// alpha-2 code (ParseStreetAddress).
func USGeocoded(loc *contact.StreetAddress) bool {
	return loc != nil && usGeocoded[strings.ToUpper(CountryToAlpha2Code(strings.TrimSpace(loc.Country)))]
}

// GeoLocated reports whether a street address is linked to a position
// (StreetAddress --geolocation--> GeoLocation) by any source, so a geocoder
// asks about an address only once.
func GeoLocated(ctx context.Context, sess et.Session, addr *dbt.Entity) bool {
	if addr == nil {
		return false
	}
	edges, err := sess.DB().OutgoingEdges(ctx, addr, time.Time{}, "geolocation")
	return err == nil && len(edges) > 0
}

// CityUncertainty is the uncertainty, in meters, of a position known only to
// be in a city, such as an IP address's from a geolocation database.
const CityUncertainty = 25000.0

// StoreGeoLocation links a street address or an IP address to the position
// src places it at (StreetAddress --geolocation--> GeoLocation, IPAddress
// --geolocation--> GeoLocation), with its uncertainty in meters (0 when the
// source gives none), and returns the position's entity, or nil when it is
// not a point on the Earth or was not stored.
func StoreGeoLocation(ctx context.Context, sess et.Session, addr *dbt.Entity, lat, lon, uncertainty float64,
	src *et.Source) *dbt.Entity {
	g := &contact.GeoLocation{Latitude: lat, Longitude: lon, Uncertainty: uncertainty}
	if addr == nil || !g.Valid() || math.IsNaN(lat) || math.IsNaN(lon) || (lat == 0 && lon == 0) {
		return nil
	}
	return LinkAsset(ctx, sess, addr, "geolocation", g, src)
}

// Meters is the distance between two points on the Earth's surface, in
// meters (the haversine formula, on a sphere of the Earth's mean radius).
func Meters(lat1, lon1, lat2, lon2 float64) float64 {
	const radius = 6371000.0
	rad := func(d float64) float64 { return d * math.Pi / 180 }
	dlat, dlon := rad(lat2-lat1), rad(lon2-lon1)
	a := math.Sin(dlat/2)*math.Sin(dlat/2) + math.Cos(rad(lat1))*math.Cos(rad(lat2))*math.Sin(dlon/2)*math.Sin(dlon/2)
	return 2 * radius * math.Asin(math.Sqrt(a))
}

// ReverseRadius is how far, in meters, a street address a reverse geocoder
// finds may be from a position and still be taken for the position's.
const ReverseRadius = 50.0

// PrecisePosition reports whether a stored position may be given a street
// address: one with an uncertainty no wider than ReverseRadius that a photo
// records (File --contains--> GeoLocation) or that is an organization's
// headquarters (Organization --hq_location--> GeoLocation). A headquarters'
// position counts only when its source gave its precision: without one it
// may be a city's. A position known only from an IP address is never one:
// an IP address's position is a city's, at best.
func PrecisePosition(ctx context.Context, sess et.Session, geo *dbt.Entity) bool {
	g, ok := geo.Asset.(*contact.GeoLocation)
	if !ok || !g.Valid() || g.Uncertainty > ReverseRadius {
		return false
	}
	for _, label := range []string{"contains", "hq_location"} {
		edges, err := sess.DB().IncomingEdges(ctx, geo, time.Time{}, label)
		if err != nil {
			continue
		}
		for _, ent := range amassdb.EachEdgeEnd(ctx, sess.DB(), edges, true) {
			switch ent.Asset.(type) {
			case *oamfile.File:
				return true
			case *oamorg.Organization:
				if g.Uncertainty > 0 {
					return true
				}
			}
		}
	}
	return false
}

// Addressed reports whether a street address is linked to a position
// (StreetAddress --geolocation--> GeoLocation), so a reverse geocoder asks
// about a position only once.
func Addressed(ctx context.Context, sess et.Session, geo *dbt.Entity) bool {
	edges, err := sess.DB().IncomingEdges(ctx, geo, time.Time{}, "geolocation")
	if err != nil {
		return false
	}
	for _, ent := range amassdb.EachEdgeEnd(ctx, sess.DB(), edges, true) {
		if _, ok := ent.Asset.(*contact.StreetAddress); ok {
			return true
		}
	}
	return false
}

// StoreAddressAt stores the street address src finds at a position and links
// it to the position (StreetAddress --geolocation--> GeoLocation), and
// returns the address's entity, or nil when it was not stored.
func StoreAddressAt(ctx context.Context, sess et.Session, geo *dbt.Entity, loc *contact.StreetAddress,
	src *et.Source) *dbt.Entity {
	if geo == nil || loc == nil {
		return nil
	}
	addr, err := CreateAsset(ctx, sess, loc, src)
	if err != nil || addr == nil {
		return nil
	}
	if _, err := Relate(ctx, sess, addr, &general.SimpleRelation{Name: "geolocation"}, geo, src); err != nil {
		return nil
	}
	return addr
}

// StoreStatedCountry stores the country src states an IP address is in, as
// its ISO 3166-1 alpha-2 code (graph.GeoCountryProperty), and reports whether
// it was stored. A code that is not two letters is not stored.
func StoreStatedCountry(ctx context.Context, sess et.Session, ip *dbt.Entity, code string, src *et.Source) bool {
	code = strings.ToUpper(strings.TrimSpace(code))
	if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return false
	}
	return AddProperty(ctx, sess, ip, graph.GeoCountryProperty, code, src) != ""
}

// GeoLocationOf returns the position a street address is linked to
// (StreetAddress --geolocation--> GeoLocation), or nil when it has none.
func GeoLocationOf(ctx context.Context, sess et.Session, addr *dbt.Entity) *contact.GeoLocation {
	if addr == nil {
		return nil
	}
	edges, err := sess.DB().OutgoingEdges(ctx, addr, time.Time{}, "geolocation")
	if err != nil {
		return nil
	}
	for _, ent := range amassdb.EachEdgeEnd(ctx, sess.DB(), edges, false) {
		if g, ok := ent.Asset.(*contact.GeoLocation); ok && g.Valid() {
			return g
		}
	}
	return nil
}

// SameStreet reports whether two streets are the same street of a country
// (an alpha-2 code) once both are in standard form: "Main Street" and
// "MAIN ST" are. An empty street names none.
func SameStreet(a, b, country string) bool {
	country = strings.ToUpper(country)
	sa, sb := standardStreet(a, country), standardStreet(b, country)
	return sa != "" && strings.EqualFold(sa, sb)
}

// SameUnit reports whether two units of an address are the same once both
// are in standard form: "Suite 200" and "STE 200" are. Two empty units are
// the same: neither address names a unit.
func SameUnit(a, b, country string) bool {
	country = strings.ToUpper(country)
	return strings.EqualFold(standardUnit(a, country), standardUnit(b, country))
}

// SameBuildingNumber reports whether two house numbers name the same
// building: equal, ignoring case and spaces ("12 A" and "12a"). An empty
// number names no building.
func SameBuildingNumber(a, b string) bool {
	norm := func(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), "")) }
	return norm(a) != "" && norm(a) == norm(b)
}
