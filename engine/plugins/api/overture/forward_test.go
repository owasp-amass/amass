// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package overture

import (
	"context"
	"io"
	"net/http"
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/open-asset-model/contact"
	"golang.org/x/time/rate"
)

// forwardSession serves the address points and Nominatim's answer for the
// postal code's area, and counts the areas asked for.
func forwardSession(t *testing.T) (*plugin, *plugintest.Session, *int) {
	t.Helper()
	p, sess := addressesSession(t)
	p.public, p.own = rate.NewLimiter(rate.Inf, 1), rate.NewLimiter(rate.Inf, 1)
	asked := 0
	sess.Web().Handle("GET nominatim.openstreetmap.org/search", func(w http.ResponseWriter, r *http.Request) {
		asked++
		if r.URL.Query().Get("postalcode") != "A1A 1A1" || r.URL.Query().Get("countrycodes") != "ca" {
			_, _ = io.WriteString(w, `[]`)
			return
		}
		_, _ = io.WriteString(w, `[{"lat":"45.501","lon":"-75.251",`+
			`"boundingbox":["45.49","45.51","-75.26","-75.24"]}]`)
	})
	return p, sess, &asked
}

func anytownCA(number string) *contact.StreetAddress {
	return &contact.StreetAddress{Address: number + " MAIN ST, ANYTOWN, ON A1A 1A1, CA", BuildingNumber: number,
		StreetName: "MAIN ST", City: "ANYTOWN", Province: "ON", PostalCode: "A1A 1A1", Country: "CA"}
}

// An address no geocoder placed is placed at the address point with its
// number and street in its postal code's area.
func TestOvertureAddressesPlacesAnAddress(t *testing.T) {
	p, sess, asked := forwardSession(t)
	addr := sess.Asset(t, anytownCA("12"))
	if err := p.forward(&et.Event{Entity: addr, Session: sess}); err != nil {
		t.Fatal(err)
	}
	g := support.GeoLocationOf(context.Background(), sess, addr)
	if g == nil || g.Latitude < 45.50019 || g.Latitude > 45.50021 || g.Longitude != -75.25 {
		t.Fatalf("position %+v", g)
	}
	if *asked != 1 {
		t.Errorf("the area was asked for %d times", *asked)
	}

	// an address placed already is not asked about
	if err := p.forward(&et.Event{Entity: addr, Session: sess}); err != nil || *asked != 1 {
		t.Errorf("asked again: %d, %v", *asked, err)
	}
}

// A number no address point has leaves the address unplaced.
func TestOvertureAddressesNeedsTheNumber(t *testing.T) {
	p, sess, _ := forwardSession(t)
	addr := sess.Asset(t, anytownCA("99"))
	if err := p.forward(&et.Event{Entity: addr, Session: sess}); err != nil {
		t.Fatal(err)
	}
	if g := support.GeoLocationOf(context.Background(), sess, addr); g != nil {
		t.Errorf("position %+v", g)
	}
}

func TestMatchPoint(t *testing.T) {
	loc := anytownCA("12")
	near := []addressPoint{
		{Number: "12", Street: "Main Street", Postcode: "A1A1A1", Country: "CA", Lat: 45.5002, Lon: -75.25},
		{Number: "12", Street: "Main Street", Country: "CA", Lat: 45.5003, Lon: -75.25},
	}
	if lat, _, ok := matchPoint(near, loc, "CA"); !ok || lat != 45.5002 {
		t.Errorf("one place: %v %v", lat, ok)
	}
	far := append(near, addressPoint{Number: "12", Street: "Main Street", Country: "CA", Lat: 45.6, Lon: -75.25})
	if _, _, ok := matchPoint(far, loc, "CA"); ok {
		t.Error("two places far apart were taken for one")
	}
	other := []addressPoint{{Number: "12", Street: "Main Street", Postcode: "B2B 2B2", Country: "CA", Lat: 45.5, Lon: -75.25}}
	if _, _, ok := matchPoint(other, loc, "CA"); ok {
		t.Error("a point in another postal code was taken")
	}
	if !samePostcode("13500-1234", "13500") || samePostcode("13500", "13501") {
		t.Error("samePostcode")
	}
}
