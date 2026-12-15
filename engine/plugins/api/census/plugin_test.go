// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package census

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/contact"
	"golang.org/x/time/rate"
)

const route = "GET geocoding.geo.census.gov/geocoder/locations/onelineaddress"

// mainStreet is a made-up US address.
func mainStreet() *contact.StreetAddress {
	return &contact.StreetAddress{Address: "1 Main St, Anytown, CA 94000, US", BuildingNumber: "1",
		StreetName: "Main St", City: "Anytown", Province: "CA", PostalCode: "94000", Country: "US"}
}

func censusSession(t *testing.T, answer string) (*plugin, *plugintest.Session, *[]string) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	var asked []string
	sess.Web().Handle(route, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		asked = append(asked, q.Get("address"))
		if q.Get("benchmark") != benchmark || q.Get("format") != "json" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, answer)
	})
	p := NewCensus().(*plugin)
	p.rlimit = rate.NewLimiter(rate.Inf, 1)
	p.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	return p, sess, &asked
}

// position is where the address is stored as being, if anywhere.
func position(t *testing.T, sess *plugintest.Session, addr *dbt.Entity) *contact.GeoLocation {
	t.Helper()
	ctx := context.Background()
	edges, err := sess.DB().OutgoingEdges(ctx, addr, time.Time{}, "geolocation")
	if err != nil || len(edges) == 0 {
		return nil
	}
	ent, err := sess.DB().FindEntityById(ctx, edges[0].ToEntity.ID)
	if err != nil {
		t.Fatal(err)
	}
	g, _ := ent.Asset.(*contact.GeoLocation)
	return g
}

func oneMatch(number string) string {
	return `{"result":{"input":{},"addressMatches":[{"matchedAddress":"` + number +
		` MAIN ST, ANYTOWN, CA, 94000","coordinates":{"x":-120.5,"y":37.25}}]}}`
}

// A US address the geocoder matches once, at its house number, is given the
// position, and is not asked about again.
func TestCensusGeocodesAUSAddress(t *testing.T) {
	p, sess, asked := censusSession(t, oneMatch("1"))
	addr := sess.Asset(t, mainStreet())
	e := &et.Event{Entity: addr, Session: sess}
	if err := p.check(e); err != nil {
		t.Fatal(err)
	}

	if len(*asked) != 1 || (*asked)[0] != "1 Main St, Anytown, CA 94000" {
		t.Fatalf("asked %q", *asked)
	}
	g := position(t, sess, addr)
	if g == nil || g.Latitude != 37.25 || g.Longitude != -120.5 {
		t.Fatalf("position %+v", g)
	}

	if err := p.check(e); err != nil || len(*asked) != 1 {
		t.Errorf("a geocoded address was asked about again: %q, %v", *asked, err)
	}
}

// An address the geocoder matches at another number, or more than once, is
// left without a position; one outside the geocoder's coverage, or with no
// street, is not asked about.
func TestCensusLeavesDoubtfulAddressesAlone(t *testing.T) {
	two := `{"result":{"addressMatches":[` +
		`{"matchedAddress":"1 MAIN ST, ANYTOWN, CA, 94000","coordinates":{"x":-120.5,"y":37.25}},` +
		`{"matchedAddress":"1 MAIN ST, ANYTOWN, CA, 94001","coordinates":{"x":-120.6,"y":37.35}}]}}`
	for name, answer := range map[string]string{"another number": oneMatch("15"), "two matches": two,
		"no match": `{"result":{"addressMatches":[]}}`} {
		p, sess, asked := censusSession(t, answer)
		addr := sess.Asset(t, mainStreet())
		if err := p.check(&et.Event{Entity: addr, Session: sess}); err != nil {
			t.Fatal(err)
		}
		if len(*asked) != 1 || position(t, sess, addr) != nil {
			t.Errorf("%s: asked %q, position %+v", name, *asked, position(t, sess, addr))
		}
	}

	p, sess, asked := censusSession(t, oneMatch("1"))
	abroad := mainStreet()
	abroad.Address, abroad.Country = "1 Main St, Anytown, CA 94000, CA", "CA"
	nostreet := mainStreet()
	nostreet.Address, nostreet.StreetName, nostreet.POBox = "PO Box 1, Anytown, CA 94000, US", "", "1"
	for _, loc := range []*contact.StreetAddress{abroad, nostreet} {
		if err := p.check(&et.Event{Entity: sess.Asset(t, loc), Session: sess}); err != nil {
			t.Fatal(err)
		}
	}
	if len(*asked) != 0 {
		t.Errorf("asked %q", *asked)
	}
}

// A failed request leaves the address to be asked about again.
func TestCensusFailureIsAskedAgain(t *testing.T) {
	p, sess, asked := censusSession(t, oneMatch("1"))
	addr := sess.Asset(t, mainStreet())
	e := &et.Event{Entity: addr, Session: sess}
	sess.Web().Down("geocoding.geo.census.gov")
	_ = p.check(e)
	if position(t, sess, addr) != nil {
		t.Fatal("a failed request gave a position")
	}
	sess.Web().Up("geocoding.geo.census.gov")
	_ = p.check(e)
	if position(t, sess, addr) == nil || len(*asked) != 1 {
		t.Errorf("asked %q, position %+v", *asked, position(t, sess, addr))
	}
}
