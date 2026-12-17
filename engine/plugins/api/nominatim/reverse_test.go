// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package nominatim

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/contact"
	oamfile "github.com/owasp-amass/open-asset-model/file"
	"github.com/owasp-amass/open-asset-model/general"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	"golang.org/x/time/rate"
)

// building is Nominatim's reverse answer: a building with a house number at
// a point.
func building(number, lat, lon string) string {
	return `{"lat":"` + lat + `","lon":"` + lon + `","category":"building","type":"yes","address":{` +
		`"house_number":"` + number + `","road":"Main Street","town":"Anytown","state":"Ontario",` +
		`"postcode":"A1A 1A1","country":"Canada","country_code":"ca"}}`
}

func reverseSession(t *testing.T, answer string) (*plugin, *plugintest.Session, *int) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	asked := 0
	sess.Web().Handle("GET nominatim.openstreetmap.org/reverse", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("lat") == "" || q.Get("lon") == "" || q.Get("format") != "jsonv2" || q.Get("zoom") != "18" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		asked++
		_, _ = io.WriteString(w, answer)
	})
	p := NewNominatim().(*plugin)
	p.public, p.own = rate.NewLimiter(rate.Inf, 1), rate.NewLimiter(rate.Inf, 1)
	p.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	return p, sess, &asked
}

// photo stores a position a photo in a document records.
func photo(t *testing.T, sess *plugintest.Session, g *contact.GeoLocation) *dbt.Entity {
	t.Helper()
	f := sess.Asset(t, &oamfile.File{URL: "https://www.acme.example/brochure.pdf", Name: "brochure.pdf",
		Type: "application/pdf"})
	geo := sess.Asset(t, g)
	sess.Edge(t, f, &general.SimpleRelation{Name: "contains"}, geo)
	return geo
}

// addressesAt are the street addresses linked to a position.
func addressesAt(t *testing.T, sess *plugintest.Session, geo *dbt.Entity) []*contact.StreetAddress {
	t.Helper()
	ctx := context.Background()
	edges, err := sess.DB().IncomingEdges(ctx, geo, time.Time{}, "geolocation")
	if err != nil {
		return nil
	}
	var out []*contact.StreetAddress
	for _, edge := range edges {
		ent, err := sess.DB().FindEntityById(ctx, edge.FromEntity.ID)
		if err != nil {
			t.Fatal(err)
		}
		if a, ok := ent.Asset.(*contact.StreetAddress); ok {
			out = append(out, a)
		}
	}
	return out
}

// A photo's position is given the address of the building Nominatim finds
// at it, within 50 meters, and asked about once.
func TestReverseGivesAPhotosPositionItsAddress(t *testing.T) {
	p, sess, asked := reverseSession(t, building("12", "45.50020", "-75.25000"))
	geo := photo(t, sess, &contact.GeoLocation{Latitude: 45.5, Longitude: -75.25, Uncertainty: 10})
	for range 2 {
		if err := p.reverse(&et.Event{Entity: geo, Session: sess}); err != nil {
			t.Fatal(err)
		}
	}
	got := addressesAt(t, sess, geo)
	if len(got) != 1 || got[0].BuildingNumber != "12" || got[0].Country != "CA" || got[0].City == "" {
		t.Fatalf("addresses %+v", got)
	}
	if *asked != 1 {
		t.Errorf("asked %d times", *asked)
	}
}

// A building farther than 50 meters, or an answer without a house number,
// gives no address.
func TestReverseNeedsANumberNearby(t *testing.T) {
	for name, answer := range map[string]string{
		"far":       building("12", "45.50100", "-75.25000"),
		"no number": building("", "45.50010", "-75.25000"),
		"nothing":   `{"error":"Unable to geocode"}`,
	} {
		p, sess, _ := reverseSession(t, answer)
		geo := photo(t, sess, &contact.GeoLocation{Latitude: 45.5, Longitude: -75.25})
		if err := p.reverse(&et.Event{Entity: geo, Session: sess}); err != nil {
			t.Fatal(err)
		}
		if got := addressesAt(t, sess, geo); len(got) != 0 {
			t.Errorf("%s: addresses %+v", name, got)
		}
	}
}

// Only a precise position is asked about: not one an IP address is placed
// at, not a photo's with a wide uncertainty, not one already addressed.
func TestReverseAsksOnlyAboutPrecisePositions(t *testing.T) {
	p, sess, asked := reverseSession(t, building("12", "45.50020", "-75.25000"))

	city := sess.Asset(t, &contact.GeoLocation{Latitude: 42.1, Longitude: -75.2, Uncertainty: 25000})
	ip := sess.Asset(t, &oamnet.IPAddress{Address: netip.MustParseAddr("198.51.100.7"), Type: "IPv4"})
	sess.Edge(t, ip, &general.SimpleRelation{Name: "geolocation"}, city)

	wide := photo(t, sess, &contact.GeoLocation{Latitude: 45.6, Longitude: -75.3, Uncertainty: 500})

	known := photo(t, sess, &contact.GeoLocation{Latitude: 45.7, Longitude: -75.4})
	addr := sess.Asset(t, abroad())
	sess.Edge(t, addr, &general.SimpleRelation{Name: "geolocation"}, known)

	for _, geo := range []*dbt.Entity{city, wide, known} {
		if err := p.reverse(&et.Event{Entity: geo, Session: sess}); err != nil {
			t.Fatal(err)
		}
	}
	if *asked != 0 {
		t.Errorf("asked %d times", *asked)
	}
}

// An organization's headquarters position is asked about when its source
// gave a precision within 50 meters; without one it may be a city's, and is
// not.
func TestReverseAsksAboutAPreciseHeadquarters(t *testing.T) {
	p, sess, asked := reverseSession(t, building("12", "45.50020", "-75.25000"))
	acme := sess.Asset(t, &oamorg.Organization{ID: "acme", Name: "Acme Example"})
	vague := sess.Asset(t, &contact.GeoLocation{Latitude: 45.6, Longitude: -75.3})
	sess.Edge(t, acme, &general.SimpleRelation{Name: "hq_location"}, vague)
	if err := p.reverse(&et.Event{Entity: vague, Session: sess}); err != nil || *asked != 0 {
		t.Fatalf("a position without a precision was asked about: %d, %v", *asked, err)
	}

	precise := sess.Asset(t, &contact.GeoLocation{Latitude: 45.5, Longitude: -75.25, Uncertainty: 11})
	sess.Edge(t, acme, &general.SimpleRelation{Name: "hq_location"}, precise)
	if err := p.reverse(&et.Event{Entity: precise, Session: sess}); err != nil {
		t.Fatal(err)
	}
	if got := addressesAt(t, sess, precise); *asked != 1 || len(got) != 1 {
		t.Errorf("asked %d times, addresses %+v", *asked, got)
	}
}
