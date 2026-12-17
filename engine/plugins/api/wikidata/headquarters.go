// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package wikidata

import (
	"context"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/contact"
)

// metersPerDegree is about how many meters one degree of latitude spans.
const metersPerDegree = 111320.0

// headquarters is what an entity's headquarters location statement (P159)
// gives: the position its coordinates qualifier (P625) names, with the
// precision Wikidata records for it in degrees, the street address
// qualifier (P6375), and the place the statement names (the city).
type headquarters struct {
	HasPosition bool
	Lat, Lon    float64
	Precision   float64
	Street      string
	City        string
}

// hqQuery is the part of the query that reads the headquarters statement.
const hqQuery = `
  OPTIONAL { ?item p:P159 ?hq .
    OPTIONAL { ?hq pqv:P625 ?hqcoord . ?hqcoord wikibase:geoLatitude ?hqlat ; wikibase:geoLongitude ?hqlon .
      OPTIONAL { ?hqcoord wikibase:geoPrecision ?hqprec . } }
    OPTIONAL { ?hq pq:P6375 ?hqstreet . }
    OPTIONAL { ?hq ps:P159 ?hqcity . } }`

// read fills the headquarters from one result row, keeping the
// first position and street address read.
func (h *headquarters) read(row map[string]string) {
	if !h.HasPosition {
		lat, err1 := strconv.ParseFloat(row["hqlat"], 64)
		lon, err2 := strconv.ParseFloat(row["hqlon"], 64)
		if err1 == nil && err2 == nil {
			h.HasPosition, h.Lat, h.Lon = true, lat, lon
			h.Precision, _ = strconv.ParseFloat(row["hqprec"], 64)
		}
	}
	if h.Street == "" {
		h.Street = strings.TrimSpace(row["hqstreet"])
	}
	if h.City == "" {
		h.City = strings.TrimSpace(row["hqcityLabel"])
	}
}

// uncertainty is the position's uncertainty in meters, from Wikidata's
// precision in degrees; 0 when Wikidata records none.
func (h headquarters) uncertainty() float64 {
	if h.Precision <= 0 || math.IsNaN(h.Precision) {
		return 0
	}
	return h.Precision * metersPerDegree
}

// storeHeadquarters stores where the organization's headquarters are: the
// street address (Organization --hq_address--> StreetAddress) at the
// position, when Wikidata gives one; otherwise the position alone
// (Organization --hq_location--> GeoLocation).
func (w *wikidata) storeHeadquarters(e *et.Event, orgent *dbt.Entity, c company) {
	h := c.HQ
	if !h.HasPosition && h.Street == "" {
		return
	}
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()

	if h.Street != "" {
		line := h.Street
		if h.City != "" && !strings.Contains(strings.ToLower(line), strings.ToLower(h.City)) {
			line += ", " + h.City
		}
		if loc := support.ParseStreetAddressIn(line, c.Country); loc != nil {
			if addr := support.LinkAsset(ctx, e.Session, orgent, "hq_address", loc, w.source); addr != nil {
				if h.HasPosition {
					support.StoreGeoLocation(ctx, e.Session, addr, h.Lat, h.Lon, h.uncertainty(), w.source)
				}
				return
			}
		}
	}
	g := &contact.GeoLocation{Latitude: h.Lat, Longitude: h.Lon, Uncertainty: h.uncertainty()}
	if h.HasPosition && g.Valid() && !(h.Lat == 0 && h.Lon == 0) {
		support.LinkAsset(ctx, e.Session, orgent, "hq_location", g, w.source)
	}
}
