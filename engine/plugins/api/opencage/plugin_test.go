// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package opencage

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/contact"
	oamfile "github.com/owasp-amass/open-asset-model/file"
	"github.com/owasp-amass/open-asset-model/general"
	"golang.org/x/time/rate"
)

// result is OpenCage's answer: one house at a point.
func result(number, lat, lng string) string {
	return `{"results":[{"geometry":{"lat":` + lat + `,"lng":` + lng + `},"confidence":10,"components":{` +
		`"house_number":"` + number + `","road":"Main Street","town":"Anytown","state":"Ontario",` +
		`"postcode":"A1A 1A1","country":"Canada","country_code":"ca"}}],"status":{"code":200}}`
}

func opencageSession(t *testing.T, status int, answer string) (*plugin, *plugintest.Session, *int) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	asked := 0
	sess.Web().Handle("GET api.opencagedata.com/geocode/v1/json", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("key") != "test-key" || q.Get("no_record") != "1" || !strings.Contains(q.Get("q"), ",") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		asked++
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	})
	p := NewOpenCage().(*plugin)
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

// Without a key nothing is asked; with one, a photo's position is given the
// address of the house OpenCage finds within 50 meters, asked once.
func TestOpenCageGivesAPhotosPositionItsAddress(t *testing.T) {
	p, sess, asked := opencageSession(t, http.StatusOK, result("12", "45.5002", "-75.25"))
	geo := photo(t, sess, &contact.GeoLocation{Latitude: 45.5, Longitude: -75.25})
	if err := p.reverse(&et.Event{Entity: geo, Session: sess}); err != nil || *asked != 0 {
		t.Fatalf("asked %d times without a key, %v", *asked, err)
	}

	sess.APIKeys("OpenCage", "test-key")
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

// A house farther than 50 meters, an unnamed road, and no result give no
// address.
func TestOpenCageNeedsANumberNearby(t *testing.T) {
	for name, answer := range map[string]string{
		"far":     result("12", "45.501", "-75.25"),
		"unnamed": strings.Replace(result("12", "45.5001", "-75.25"), "Main Street", "unnamed road", 1),
		"nothing": `{"results":[],"status":{"code":200}}`,
	} {
		p, sess, _ := opencageSession(t, http.StatusOK, answer)
		sess.APIKeys("OpenCage", "test-key")
		geo := photo(t, sess, &contact.GeoLocation{Latitude: 45.5, Longitude: -75.25})
		if err := p.reverse(&et.Event{Entity: geo, Session: sess}); err != nil {
			t.Fatal(err)
		}
		if got := addressesAt(t, sess, geo); len(got) != 0 {
			t.Errorf("%s: addresses %+v", name, got)
		}
	}
}

// A failed request is logged without the key, and asked again later.
func TestOpenCageKeepsTheKeyOutOfTheLog(t *testing.T) {
	p, sess, asked := opencageSession(t, http.StatusPaymentRequired, `{"status":{"code":402}}`)
	sess.APIKeys("OpenCage", "test-key")
	var logged bytes.Buffer
	sess.SetLog(slog.New(slog.NewTextHandler(&logged, nil)))
	geo := photo(t, sess, &contact.GeoLocation{Latitude: 45.5, Longitude: -75.25})
	for range 2 {
		if err := p.reverse(&et.Event{Entity: geo, Session: sess}); err != nil {
			t.Fatal(err)
		}
	}
	if *asked != 2 {
		t.Errorf("a failed request was not asked again: %d", *asked)
	}
	if strings.Contains(logged.String(), "test-key") || !strings.Contains(logged.String(), "402") {
		t.Errorf("the log: %s", logged.String())
	}

	sess.Web().Down("api.opencagedata.com")
	logged.Reset()
	if err := p.reverse(&et.Event{Entity: geo, Session: sess}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logged.String(), "test-key") || !strings.Contains(logged.String(), "did not get through") {
		t.Errorf("the log of a request that did not get through: %s", logged.String())
	}
}
