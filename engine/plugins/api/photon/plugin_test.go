// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package photon

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/contact"
	oamfile "github.com/owasp-amass/open-asset-model/file"
	"github.com/owasp-amass/open-asset-model/general"
	"golang.org/x/time/rate"
)

// house is Photon's reverse answer: one house at a point, longitude first.
func house(number, lon, lat string) string {
	return `{"type":"FeatureCollection","features":[{"type":"Feature","geometry":{"type":"Point",` +
		`"coordinates":[` + lon + `,` + lat + `]},"properties":{"osm_key":"building","housenumber":"` + number +
		`","street":"Main Street","city":"Anytown","state":"Ontario","postcode":"A1A 1A1",` +
		`"countrycode":"CA","type":"house"}}]}`
}

func photonSession(t *testing.T, answer string) (*plugin, *plugintest.Session, *int) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	asked := 0
	sess.Web().Handle("GET photon.acme.example/reverse", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("lat") == "" || r.URL.Query().Get("lon") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		asked++
		_, _ = io.WriteString(w, answer)
	})
	p := NewPhoton().(*plugin)
	p.rlimit = rate.NewLimiter(rate.Inf, 1)
	p.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	return p, sess, &asked
}

func photo(t *testing.T, sess *plugintest.Session, g *contact.GeoLocation) *dbt.Entity {
	t.Helper()
	f := sess.Asset(t, &oamfile.File{URL: "https://www.acme.example/brochure.pdf", Name: "brochure.pdf",
		Type: "application/pdf"})
	geo := sess.Asset(t, g)
	sess.Edge(t, f, &general.SimpleRelation{Name: "contains"}, geo)
	return geo
}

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

// Without options.photon_url nothing is asked; with it, a photo's position
// is given the address of the house the server finds within 50 meters.
func TestPhotonGivesAPhotosPositionItsAddress(t *testing.T) {
	p, sess, asked := photonSession(t, house("12", "-75.25000", "45.50020"))
	geo := photo(t, sess, &contact.GeoLocation{Latitude: 45.5, Longitude: -75.25})
	if err := p.reverse(&et.Event{Entity: geo, Session: sess}); err != nil || *asked != 0 {
		t.Fatalf("asked %d times without a server, %v", *asked, err)
	}

	sess.Config().Options = map[string]any{config.PhotonURLOption: "https://photon.acme.example/"}
	for range 2 {
		if err := p.reverse(&et.Event{Entity: geo, Session: sess}); err != nil {
			t.Fatal(err)
		}
	}
	got := addressesAt(t, sess, geo)
	if len(got) != 1 || got[0].BuildingNumber != "12" || got[0].Country != "CA" {
		t.Fatalf("addresses %+v", got)
	}
	if *asked != 1 {
		t.Errorf("asked %d times", *asked)
	}
}

// A house farther than 50 meters, an answer without a number, and no
// answer give no address.
func TestPhotonNeedsANumberNearby(t *testing.T) {
	for name, answer := range map[string]string{
		"far":       house("12", "-75.25000", "45.50100"),
		"no number": house("", "-75.25000", "45.50010"),
		"nothing":   `{"type":"FeatureCollection","features":[]}`,
	} {
		p, sess, _ := photonSession(t, answer)
		sess.Config().Options = map[string]any{config.PhotonURLOption: "https://photon.acme.example"}
		geo := photo(t, sess, &contact.GeoLocation{Latitude: 45.5, Longitude: -75.25})
		if err := p.reverse(&et.Event{Entity: geo, Session: sess}); err != nil {
			t.Fatal(err)
		}
		if got := addressesAt(t, sess, geo); len(got) != 0 {
			t.Errorf("%s: addresses %+v", name, got)
		}
	}
}
