// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package nominatim

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/contact"
	"golang.org/x/time/rate"
)

// abroad is a made-up address outside the United States.
func abroad() *contact.StreetAddress {
	return &contact.StreetAddress{Address: "12 Main St, Anytown, ON A1A 1A1, CA", BuildingNumber: "12",
		StreetName: "Main St", City: "Anytown", Province: "ON", PostalCode: "A1A 1A1", Country: "CA"}
}

func house(number, lat, lon string) string {
	return `{"lat":"` + lat + `","lon":"` + lon + `","address":{"house_number":"` + number +
		`","road":"Main Street","country_code":"ca"}}`
}

func nominatimSession(t *testing.T, route, answer string) (*plugin, *plugintest.Session, *[]string) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	var asked []string
	sess.Web().Handle(route, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		asked = append(asked, q.Get("street"))
		if !strings.HasPrefix(r.UserAgent(), "OWASP-Amass/") || q.Get("countrycodes") != "ca" ||
			q.Get("format") != "jsonv2" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, answer)
	})
	p := NewNominatim().(*plugin)
	p.public, p.own = rate.NewLimiter(rate.Inf, 1), rate.NewLimiter(rate.Inf, 1)
	p.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	return p, sess, &asked
}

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

const publicRoute = "GET nominatim.openstreetmap.org/search"

// An address outside the United States that Nominatim finds at its house
// number is given the position, asked as OWASP-Amass, and only once.
func TestNominatimGeocodesAnAddressAbroad(t *testing.T) {
	p, sess, asked := nominatimSession(t, publicRoute, "["+house("12", "45.5", "-75.25")+","+
		house("12", "45.5001", "-75.2501")+"]")
	addr := sess.Asset(t, abroad())
	e := &et.Event{Entity: addr, Session: sess}
	if err := p.check(e); err != nil {
		t.Fatal(err)
	}
	if len(*asked) != 1 || (*asked)[0] != "12 Main St" {
		t.Fatalf("asked %q", *asked)
	}
	if g := position(t, sess, addr); g == nil || g.Latitude != 45.5 || g.Longitude != -75.25 {
		t.Fatalf("position %+v", g)
	}
	if err := p.check(e); err != nil || len(*asked) != 1 {
		t.Errorf("a geocoded address was asked about again: %q, %v", *asked, err)
	}
}

// An answer at another number, or two places far apart, leaves the address
// without a position; a US address, or one with no house number, is not
// asked about.
func TestNominatimLeavesDoubtfulAddressesAlone(t *testing.T) {
	for name, answer := range map[string]string{
		"another number": "[" + house("14", "45.5", "-75.25") + "]",
		"two places":     "[" + house("12", "45.5", "-75.25") + "," + house("12", "46.5", "-76.25") + "]",
		"nothing":        "[]",
	} {
		p, sess, asked := nominatimSession(t, publicRoute, answer)
		addr := sess.Asset(t, abroad())
		if err := p.check(&et.Event{Entity: addr, Session: sess}); err != nil {
			t.Fatal(err)
		}
		if len(*asked) != 1 || position(t, sess, addr) != nil {
			t.Errorf("%s: asked %q, position %+v", name, *asked, position(t, sess, addr))
		}
	}

	p, sess, asked := nominatimSession(t, publicRoute, "["+house("12", "45.5", "-75.25")+"]")
	us := abroad()
	us.Address, us.Province, us.PostalCode, us.Country = "12 Main St, Anytown, CA 94000, US", "CA", "94000", "US"
	nonumber := abroad()
	nonumber.Address, nonumber.BuildingNumber = "Main St, Anytown, ON A1A 1A1, CA", ""
	for _, loc := range []*contact.StreetAddress{us, nonumber} {
		if err := p.check(&et.Event{Entity: sess.Asset(t, loc), Session: sess}); err != nil {
			t.Fatal(err)
		}
	}
	if len(*asked) != 0 {
		t.Errorf("asked %q", *asked)
	}
}

// options.nominatim_url sends the questions to the user's own server.
func TestNominatimAsksTheConfiguredServer(t *testing.T) {
	p, sess, asked := nominatimSession(t, "GET geocode.acme.example/search", "["+house("12", "45.5", "-75.25")+"]")
	sess.Config().Options = map[string]any{config.NominatimURLOption: "https://geocode.acme.example/"}
	addr := sess.Asset(t, abroad())
	if err := p.check(&et.Event{Entity: addr, Session: sess}); err != nil {
		t.Fatal(err)
	}
	if len(*asked) != 1 || position(t, sess, addr) == nil {
		t.Errorf("asked %q, position %+v", *asked, position(t, sess, addr))
	}
	for _, r := range sess.Web().Requests() {
		if strings.Contains(r, "openstreetmap.org") {
			t.Errorf("OpenStreetMap's server was asked: %s", r)
		}
	}
}

func TestMeters(t *testing.T) {
	if d := meters(45.5, -75.25, 45.5009, -75.25); d < 95 || d > 105 {
		t.Errorf("0.0009 degrees of latitude is %v m, want about 100", d)
	}
}
