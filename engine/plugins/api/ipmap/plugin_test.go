// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ipmap

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph"
	dbt "github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/contact"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	"golang.org/x/time/rate"
)

const anytown = `{"location":{"type":"city","cityName":"Anytown","countryCodeAlpha2":"US",` +
	`"latitude":42.1,"longitude":-75.2,"score":42.5},"alternatives":[]}`

// ipmapSession answers every question with answer and records the engines
// each question asked for.
func ipmapSession(t *testing.T, status int, answer string) (*plugin, *plugintest.Session, *[]string) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	var asked []string
	sess.Web().Handle("GET ipmap-api.ripe.net/v1/locate/", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/best") || r.URL.Query().Get("client") != "owasp-amass" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		asked = append(asked, r.URL.Query().Get("engines"))
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	})
	p := NewIPmap().(*plugin)
	p.rlimit = rate.NewLimiter(rate.Inf, 1)
	p.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	return p, sess, &asked
}

func address(t *testing.T, sess *plugintest.Session, ip string) *dbt.Entity {
	t.Helper()
	return sess.Asset(t, &oamnet.IPAddress{Address: netip.MustParseAddr(ip), Type: "IPv4"})
}

func positions(t *testing.T, sess *plugintest.Session, from *dbt.Entity) []*contact.GeoLocation {
	t.Helper()
	ctx := context.Background()
	edges, err := sess.DB().OutgoingEdges(ctx, from, time.Time{}, "geolocation")
	if err != nil {
		return nil
	}
	var out []*contact.GeoLocation
	for _, edge := range edges {
		ent, err := sess.DB().FindEntityById(ctx, edge.ToEntity.ID)
		if err != nil {
			t.Fatal(err)
		}
		if g, ok := ent.Asset.(*contact.GeoLocation); ok {
			out = append(out, g)
		}
	}
	return out
}

// countries are the countries stored on an address as stated by a source.
func countries(t *testing.T, sess *plugintest.Session, ent *dbt.Entity) []string {
	t.Helper()
	tags, err := sess.DB().FindEntityTags(context.Background(), ent, time.Time{}, graph.GeoCountryProperty)
	if err != nil {
		return nil
	}
	var out []string
	for _, tag := range tags {
		out = append(out, tag.Property.Value())
	}
	return out
}

// An address IPmap places in a city gets the city's position with a
// city-wide uncertainty, and is asked about once.
func TestIPmapPlacesAnAddressInItsCity(t *testing.T) {
	p, sess, asked := ipmapSession(t, http.StatusOK, anytown)
	addr := address(t, sess, "198.51.100.7")
	for range 2 {
		if err := p.check(&et.Event{Entity: addr, Session: sess}); err != nil {
			t.Fatal(err)
		}
	}
	got := positions(t, sess, addr)
	if len(got) != 1 || got[0].Latitude != 42.1 || got[0].Longitude != -75.2 ||
		got[0].Uncertainty != support.CityUncertainty {
		t.Fatalf("positions %+v", got)
	}
	if c := countries(t, sess, addr); len(c) != 1 || c[0] != "US" {
		t.Errorf("countries %v", c)
	}
	if len(*asked) != 1 {
		t.Errorf("asked %d times", len(*asked))
	}
}

// A passive run never asks the engines that have RIPE Atlas measure the
// address; an active run asks them only about an address its scope names.
func TestIPmapMeasuresOnlyOnActiveRunsInScope(t *testing.T) {
	p, sess, asked := ipmapSession(t, http.StatusOK, anytown)
	sess.Scope().AddCIDR("198.51.100.0/24")
	measuring := func(engines string) bool {
		return strings.Contains(engines, "single-radius") || strings.Contains(engines, "simple-anycast")
	}

	if err := p.check(&et.Event{Entity: address(t, sess, "198.51.100.7"), Session: sess}); err != nil {
		t.Fatal(err)
	}
	sess.Config().Active = true
	if err := p.check(&et.Event{Entity: address(t, sess, "203.0.113.7"), Session: sess}); err != nil {
		t.Fatal(err)
	}
	if err := p.check(&et.Event{Entity: address(t, sess, "198.51.100.8"), Session: sess}); err != nil {
		t.Fatal(err)
	}

	if len(*asked) != 3 {
		t.Fatalf("asked %v", *asked)
	}
	if measuring((*asked)[0]) || measuring((*asked)[1]) {
		t.Errorf("measuring engines asked on a passive run or out of scope: %v", *asked)
	}
	if !measuring((*asked)[2]) || !strings.Contains((*asked)[2], "latency") {
		t.Errorf("an active run in scope asked %q", (*asked)[2])
	}
}

// No city, no position: an answer naming only a country, an empty answer and
// a failure leave the address without one, and a failure is asked again.
func TestIPmapNeedsACity(t *testing.T) {
	for _, tc := range []struct {
		name, answer string
		status       int
		again        bool
	}{
		{"country", `{"location":{"type":"country","countryCodeAlpha2":"US","latitude":39.8,"longitude":-98.5}}`,
			http.StatusOK, false},
		{"none", `{"location":null,"alternatives":[]}`, http.StatusOK, false},
		{"failure", `busy`, http.StatusTooManyRequests, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, sess, asked := ipmapSession(t, tc.status, tc.answer)
			addr := address(t, sess, "198.51.100.7")
			for range 2 {
				if err := p.check(&et.Event{Entity: addr, Session: sess}); err != nil {
					t.Fatal(err)
				}
			}
			if got := positions(t, sess, addr); len(got) != 0 {
				t.Errorf("positions %+v", got)
			}
			// a country-wide answer still names the country
			if c := countries(t, sess, addr); (tc.name == "country") != (len(c) == 1) {
				t.Errorf("countries %v", c)
			}
			if want := map[bool]int{true: 2, false: 1}[tc.again]; len(*asked) != want {
				t.Errorf("asked %d times, want %d", len(*asked), want)
			}
		})
	}
}
