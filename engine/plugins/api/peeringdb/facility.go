// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package peeringdb

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oamcon "github.com/owasp-amass/open-asset-model/contact"
)

// netFacility is a PeeringDB record of a network's presence at a facility.
type netFacility struct {
	FacID int `json:"fac_id"`
}

// facility is a PeeringDB facility record, as far as Amass reads it.
type facility struct {
	ID        int      `json:"id"`
	Name      string   `json:"name"`
	OrgName   string   `json:"org_name"`
	Address1  string   `json:"address1"`
	Address2  string   `json:"address2"`
	City      string   `json:"city"`
	State     string   `json:"state"`
	Zipcode   string   `json:"zipcode"`
	Country   string   `json:"country"`
	Latitude  *float64 `json:"latitude"`
	Longitude *float64 `json:"longitude"`
}

// address is the facility's postal address on one line.
func (f facility) address() string {
	return organization{Address1: f.Address1, Address2: f.Address2, City: f.City, State: f.State,
		Zipcode: f.Zipcode, Country: f.Country}.address()
}

// streetAddress is the facility's street address: parsed with libpostal
// when it runs, or else put together from PeeringDB's fields, which give the
// street line, city, state, postal code and country apart.
func (f facility) streetAddress() *oamcon.StreetAddress {
	if loc := support.ParseStreetAddressIn(f.address(), f.Country); loc != nil {
		return loc
	}
	street := strings.TrimSpace(strings.TrimSpace(f.Address1) + " " + strings.TrimSpace(f.Address2))
	if street == "" {
		return nil
	}
	return support.NormalizeStreetAddress(&oamcon.StreetAddress{Address: street, City: f.City,
		Province: f.State, PostalCode: f.Zipcode, Country: f.Country})
}

// facilities stores the facilities the network with netID is present at, as
// the AS's facility records, and returns how many were stored. At most
// max_facilities are read, in one request.
func (p *peeringDB) facilities(ctx context.Context, e *et.Event, as *dbt.Entity, netID int) int {
	var links []netFacility
	if !p.get(e, fmt.Sprintf("%s%s?net_id=%d", p.catalog.API, p.catalog.NetFacPath, netID),
		func(data json.RawMessage) bool { return json.Unmarshal(data, &links) == nil }) {
		return 0
	}

	var ids []string
	seen := map[int]bool{}
	for _, l := range links {
		if l.FacID <= 0 || seen[l.FacID] {
			continue
		}
		if len(ids) >= p.catalog.MaxFacilities {
			break
		}
		seen[l.FacID] = true
		ids = append(ids, strconv.Itoa(l.FacID))
	}
	if len(ids) == 0 {
		return 0
	}

	var facs []facility
	if !p.get(e, fmt.Sprintf("%s%s?id__in=%s", p.catalog.API, p.catalog.FacPath, strings.Join(ids, ",")),
		func(data json.RawMessage) bool { return json.Unmarshal(data, &facs) == nil }) {
		return 0
	}
	n := 0
	for _, f := range facs {
		if seen[f.ID] && p.storeFacility(ctx, e, as, f) {
			n++
		}
	}
	return n
}

// storeFacility stores a facility as a ContactRecord keyed by its PeeringDB
// page, which the AS points at (facility): its street address, at the
// position PeeringDB gives it, and the organization operating it.
func (p *peeringDB) storeFacility(ctx context.Context, e *et.Event, as *dbt.Entity, f facility) bool {
	page := fmt.Sprintf("%s%d", p.catalog.FacPageURL, f.ID)
	cr, err := support.CreateAsset(ctx, e.Session, &oamcon.ContactRecord{DiscoveredAt: page}, p.source)
	if err != nil || cr == nil {
		return false
	}
	support.Link(ctx, e.Session, as, "facility", cr, p.source)

	if loc := f.streetAddress(); loc != nil {
		addr := support.LinkAsset(ctx, e.Session, cr, "street_address", loc, p.source)
		if addr != nil && f.Latitude != nil && f.Longitude != nil {
			support.StoreGeoLocation(ctx, e.Session, addr, *f.Latitude, *f.Longitude, 0, p.source)
		}
	}
	_ = org.LinkContactOrg(e, cr, f.OrgName, p.source)
	return true
}
