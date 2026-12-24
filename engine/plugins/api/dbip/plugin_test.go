// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dbip

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/mmdb/mmdbtest"
	dbt "github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/contact"
	oamnet "github.com/owasp-amass/open-asset-model/network"
)

// database is a city database of documentation networks: one placed in a
// city, one only in a country.
func database() []byte {
	return mmdbtest.Build(6, 24, []mmdbtest.Entry{
		{Prefix: "198.51.100.0/24", Record: mmdbtest.City("Anytown", "US", 42.1, -75.2)},
		{Prefix: "203.0.113.0/25", Record: map[string]any{
			"country":  map[string]any{"iso_code": "US"},
			"location": map[string]any{"latitude": 37.751, "longitude": -97.822},
		}},
	}, nil)
}

func gzipped(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// dbipSession serves the months in published from a fake download server and
// returns the plugin, keeping its database in a directory of the test's.
func dbipSession(t *testing.T, now time.Time, published ...string) (*plugin, *plugintest.Session, *int) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	body := gzipped(t, database())
	downloads := 0
	sess.Web().Handle("GET download.db-ip.com/free/", func(w http.ResponseWriter, r *http.Request) {
		for _, m := range published {
			if r.URL.Path == "/free/dbip-city-lite-"+m+".mmdb.gz" {
				downloads++
				_, _ = w.Write(body)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	})

	p := NewDBIP().(*plugin)
	p.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	p.store.dir = t.TempDir()
	p.store.now = func() time.Time { return now }
	t.Cleanup(p.store.close)
	return p, sess, &downloads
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

var december = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// The first address downloads the month's database once, and an address the
// database places in a city gets the city's position, with a city-wide
// uncertainty.
func TestDBIPPlacesAnAddressInItsCity(t *testing.T) {
	p, sess, downloads := dbipSession(t, december, "2026-12")
	addr := address(t, sess, "198.51.100.7")
	if err := p.check(&et.Event{Entity: addr, Session: sess}); err != nil {
		t.Fatal(err)
	}
	got := positions(t, sess, addr)
	if len(got) != 1 || got[0].Latitude != 42.1 || got[0].Longitude != -75.2 ||
		got[0].Uncertainty != support.CityUncertainty {
		t.Fatalf("positions %+v", got)
	}
	if c := countries(t, sess, addr); len(c) != 1 || c[0] != "US" {
		t.Errorf("countries %v", c)
	}

	other := address(t, sess, "198.51.100.9")
	if err := p.check(&et.Event{Entity: other, Session: sess}); err != nil {
		t.Fatal(err)
	}
	if *downloads != 1 {
		t.Errorf("%d downloads, want 1", *downloads)
	}
	if _, err := os.Stat(filepath.Join(p.store.dir, "dbip-city-lite-2026-12.mmdb")); err != nil {
		t.Errorf("the database is not kept: %v", err)
	}
}

// An address placed only in a country, and one the database does not hold,
// are left without a position; the country named is still kept.
func TestDBIPLeavesACountryAlone(t *testing.T) {
	p, sess, _ := dbipSession(t, december, "2026-12")
	for ip, want := range map[string]int{"203.0.113.5": 1, "203.0.113.200": 0} {
		addr := address(t, sess, ip)
		if err := p.check(&et.Event{Entity: addr, Session: sess}); err != nil {
			t.Fatal(err)
		}
		if got := positions(t, sess, addr); len(got) != 0 {
			t.Errorf("%s: positions %+v", ip, got)
		}
		if c := countries(t, sess, addr); len(c) != want {
			t.Errorf("%s: countries %v", ip, c)
		}
	}
}

// Early in a month, before its database is published, last month's is used.
func TestDBIPUsesLastMonthsUntilThisMonthsIsOut(t *testing.T) {
	p, sess, _ := dbipSession(t, time.Date(2027, 1, 1, 2, 0, 0, 0, time.UTC), "2026-12")
	addr := address(t, sess, "198.51.100.7")
	if err := p.check(&et.Event{Entity: addr, Session: sess}); err != nil {
		t.Fatal(err)
	}
	if got := positions(t, sess, addr); len(got) != 1 {
		t.Fatalf("positions %+v", got)
	}
	if p.store.month != "2026-12" {
		t.Errorf("month %q", p.store.month)
	}
}

// A database kept from an earlier run is used without a download; a new
// month's replaces it and the old file is removed.
func TestDBIPKeepsAndReplacesItsDatabase(t *testing.T) {
	p, sess, downloads := dbipSession(t, december, "2026-12")
	old := filepath.Join(p.store.dir, "dbip-city-lite-2026-11.mmdb")
	if err := os.WriteFile(old, database(), 0o600); err != nil {
		t.Fatal(err)
	}

	addr := address(t, sess, "198.51.100.7")
	if r := p.store.reader(context.Background(), sess.Clients().Bulk); r == nil || p.store.month != "2026-11" {
		t.Fatalf("the kept database was not opened: %v %q", r, p.store.month)
	}
	if *downloads != 0 {
		t.Fatalf("%d downloads before a new month was asked for", *downloads)
	}

	// the next lookup notices the new month and downloads it in the background
	if err := p.check(&et.Event{Entity: addr, Session: sess}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		p.store.mu.Lock()
		month := p.store.month
		p.store.mu.Unlock()
		if month == "2026-12" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the new month's database was not downloaded (month %q)", month)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// the old file goes just after the new database is in place; Windows does
	// not remove a file that is still open
	for runtime.GOOS != "windows" {
		if _, err := os.Stat(old); os.IsNotExist(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the old database was not removed")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A file that is not a city database is not kept.
func TestDBIPRefusesAnotherDatabase(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.Web().Reply("GET download.db-ip.com/free/dbip-city-lite-2026-12.mmdb.gz", http.StatusOK,
		string(gzipped(t, []byte("not a database"))))
	s := newStore()
	s.dir = t.TempDir()
	s.now = func() time.Time { return december }
	if r := s.reader(context.Background(), sess.Clients().Bulk); r != nil {
		t.Fatal("a damaged download was used")
	}
	entries, _ := os.ReadDir(s.dir)
	if len(entries) != 0 {
		t.Errorf("files left behind: %v", entries)
	}
	// it is not asked for again at once
	if r := s.reader(context.Background(), sess.Clients().Bulk); r != nil || len(sess.Web().Requests()) != 1 {
		t.Errorf("asked %d times", len(sess.Web().Requests()))
	}
}
