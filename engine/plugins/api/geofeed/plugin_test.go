// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package geofeed

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph"
	dbt "github.com/owasp-amass/asset-db/types"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
	"golang.org/x/time/rate"
)

const feedAt = "https://noc.acme.example/geofeed.csv"

// geofeedSession serves the sample feed and counts its fetches.
func geofeedSession(t *testing.T) (*plugin, *plugintest.Session, *int) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	fetched := 0
	sess.Web().Handle("GET noc.acme.example/geofeed.csv", func(w http.ResponseWriter, _ *http.Request) {
		fetched++
		_, _ = io.WriteString(w, sample)
	})
	p := NewGeofeed().(*plugin)
	p.rlimit = rate.NewLimiter(rate.Inf, 1)
	p.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	return p, sess, &fetched
}

// network stores 198.51.100.0/24 and, withRecord, its registration naming
// the feed, and returns the netblock and the registration.
func network(t *testing.T, sess *plugintest.Session, withRecord bool) (*dbt.Entity, *dbt.Entity) {
	t.Helper()
	cidr := netip.MustParsePrefix("198.51.100.0/24")
	nb := sess.Asset(t, &oamnet.Netblock{CIDR: cidr, Type: "IPv4"})
	if !withRecord {
		return nb, nil
	}
	return nb, register(t, sess, nb)
}

func register(t *testing.T, sess *plugintest.Session, nb *dbt.Entity) *dbt.Entity {
	t.Helper()
	cidr := nb.Asset.(*oamnet.Netblock).CIDR
	rec := sess.Asset(t, &oamreg.IPNetRecord{CIDR: cidr, Handle: "NET-198-51-100-0-1", Type: "IPv4",
		StartAddress: netip.MustParseAddr("198.51.100.0"), EndAddress: netip.MustParseAddr("198.51.100.255"),
		Name: "TEST-NET-2"})
	sess.Edge(t, nb, &oamgen.SimpleRelation{Name: "registration"}, rec)
	support.AddProperty(context.Background(), sess, rec, graph.GeofeedProperty, feedAt, nil)
	return rec
}

func address(t *testing.T, sess *plugintest.Session, nb *dbt.Entity, ip string) *dbt.Entity {
	t.Helper()
	a := sess.Asset(t, &oamnet.IPAddress{Address: netip.MustParseAddr(ip), Type: "IPv4"})
	sess.Edge(t, nb, &oamgen.SimpleRelation{Name: "contains"}, a)
	return a
}

func properties(t *testing.T, sess *plugintest.Session, ent *dbt.Entity, name string) []string {
	t.Helper()
	tags, err := sess.DB().FindEntityTags(context.Background(), ent, time.Time{}, name)
	if err != nil {
		return nil
	}
	var out []string
	for _, tag := range tags {
		out = append(out, tag.Property.Value())
	}
	return out
}

// An address of a network whose registration names a feed is given the
// country of the feed's narrowest line holding it, with the feed's URL; the
// feed is fetched once.
func TestGeofeedStatesTheOwnersCountry(t *testing.T) {
	p, sess, fetched := geofeedSession(t)
	nb, _ := network(t, sess, true)
	for ip, want := range map[string]string{"198.51.100.7": "US", "198.51.100.200": "CA"} {
		a := address(t, sess, nb, ip)
		if err := p.checkAddress(&et.Event{Entity: a, Session: sess}); err != nil {
			t.Fatal(err)
		}
		if got := properties(t, sess, a, graph.GeoCountryProperty); !slices.Equal(got, []string{want}) {
			t.Errorf("%s: countries %v, want %s", ip, got, want)
		}
		if got := properties(t, sess, a, graph.GeofeedProperty); !slices.Equal(got, []string{feedAt}) {
			t.Errorf("%s: geofeed %v", ip, got)
		}
	}
	if *fetched != 1 {
		t.Errorf("the feed was fetched %d times", *fetched)
	}
}

// An address that comes before its network's registration waits for it, and
// is read when the registration is stored.
func TestGeofeedWaitsForTheRegistration(t *testing.T) {
	p, sess, fetched := geofeedSession(t)
	nb, _ := network(t, sess, false)
	a := address(t, sess, nb, "198.51.100.7")
	if err := p.checkAddress(&et.Event{Entity: a, Session: sess}); err != nil {
		t.Fatal(err)
	}
	if got := properties(t, sess, a, graph.GeoCountryProperty); len(got) != 0 || *fetched != 0 {
		t.Fatalf("read before the registration: %v, %d fetches", got, *fetched)
	}

	rec := register(t, sess, nb)
	if err := p.checkRecord(&et.Event{Entity: rec, Session: sess}); err != nil {
		t.Fatal(err)
	}
	if got := properties(t, sess, a, graph.GeoCountryProperty); !slices.Equal(got, []string{"US"}) {
		t.Errorf("countries %v", got)
	}
	if len(p.waiting) != 0 {
		t.Errorf("%d addresses still waiting", len(p.waiting))
	}
}

// A registration without a feed, and a feed without a line for the address,
// store nothing.
func TestGeofeedWithoutALine(t *testing.T) {
	p, sess, _ := geofeedSession(t)
	cidr := netip.MustParsePrefix("203.0.113.0/24")
	nb := sess.Asset(t, &oamnet.Netblock{CIDR: cidr, Type: "IPv4"})
	rec := sess.Asset(t, &oamreg.IPNetRecord{CIDR: cidr, Handle: "NET-203-0-113-0-1", Type: "IPv4",
		StartAddress: netip.MustParseAddr("203.0.113.0"), EndAddress: netip.MustParseAddr("203.0.113.255"),
		Name: "TEST-NET-3"})
	sess.Edge(t, nb, &oamgen.SimpleRelation{Name: "registration"}, rec)
	a := address(t, sess, nb, "203.0.113.9")
	if err := p.checkAddress(&et.Event{Entity: a, Session: sess}); err != nil {
		t.Fatal(err)
	}
	if got := properties(t, sess, a, graph.GeoCountryProperty); len(got) != 0 {
		t.Errorf("countries %v without a feed", got)
	}
	if len(p.waiting) != 0 {
		t.Error("an address of a registration without a feed waits")
	}
}
