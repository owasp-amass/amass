// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package routing

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/general"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	"golang.org/x/time/rate"
)

// statAnnounced is an announced-prefixes answer as RIPEstat gives one: the
// two weeks before now, so with a prefix the system has stopped announcing.
const statAnnounced = `{"status": "ok", "data": {"resource": "64500",
 "query_starttime": "2026-12-05T16:00:00", "query_endtime": "2026-12-19T16:00:00",
 "latest_time": "2026-12-19T16:00:00", "earliest_time": "2000-08-01T00:00:00",
 "prefixes": [
  {"prefix": "203.0.113.0/24", "timelines": [{"starttime": "2026-12-05T16:00:00", "endtime": "2026-12-08T00:00:00"},
    {"starttime": "2026-12-10T08:00:00", "endtime": "2026-12-19T16:00:00"}]},
  {"prefix": "192.0.2.0/24", "timelines": [{"starttime": "2026-12-05T16:00:00", "endtime": "2026-12-19T16:00:00"}]},
  {"prefix": "198.51.100.0/24", "timelines": [{"starttime": "2026-12-05T16:00:00", "endtime": "2026-12-11T08:00:00"}]},
  {"prefix": "2001:db8::/32", "timelines": [{"starttime": "2026-12-05T16:00:00", "endtime": "2026-12-19T16:00:00"}]},
  {"prefix": "192.0.2.77/24", "timelines": [{"starttime": "2026-12-05T16:00:00", "endtime": "2026-12-19T16:00:00"}]},
  {"prefix": "not a prefix", "timelines": [{"starttime": "2026-12-05T16:00:00", "endtime": "2026-12-19T16:00:00"}]}
 ]}}`

// The prefixes announced now are those with a timeline that ends at the
// answer's latest time: one withdrawn since is counted, not kept, as is an
// entry that names no prefix; an answer without that time is not read.
func TestParseAnnounced(t *testing.T) {
	ans, err := parseAnnounced([]byte(statAnnounced))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range ans.prefixes {
		got = append(got, p.String())
	}
	if want := []string{"192.0.2.0/24", "203.0.113.0/24", "2001:db8::/32"}; !slices.Equal(got, want) {
		t.Errorf("announced now = %v, want %v", got, want)
	}
	if ans.withdrawn != 1 || ans.unreadable != 1 {
		t.Errorf("withdrawn %d, unreadable %d, want 1 and 1", ans.withdrawn, ans.unreadable)
	}

	for name, bad := range map[string]string{
		"no latest time": `{"data": {"prefixes": [{"prefix": "192.0.2.0/24", "timelines": [{"endtime": "2026-12-19T16:00:00"}]}]}}`,
		"not JSON":       `<html>Service Unavailable</html>`,
	} {
		if ans, err := parseAnnounced([]byte(bad)); err == nil || len(ans.prefixes) != 0 {
			t.Errorf("%s: read %v, %v", name, ans.prefixes, err)
		}
	}
	// an autonomous system that announces nothing
	ans, err = parseAnnounced([]byte(`{"data": {"prefixes": [], "latest_time": "2026-12-19T16:00:00"}}`))
	if err != nil || len(ans.prefixes) != 0 {
		t.Errorf("an empty answer: %v, %v", ans.prefixes, err)
	}
}

// announcedBy returns the netblocks the autonomous system is stored as
// announcing, in order.
func announcedBy(t *testing.T, sess *plugintest.Session, as *dbt.Entity) []string {
	t.Helper()
	var out []string
	for _, nb := range linkedTo(t, sess, as, "announces") {
		out = append(out, nb.Asset.(*oamnet.Netblock).CIDR.String())
	}
	slices.Sort(out)
	return out
}

// announcedCount returns the values of the system's announced_prefixes
// property.
func announcedCount(t *testing.T, sess *plugintest.Session, as *dbt.Entity) []string {
	t.Helper()
	tags, err := sess.DB().FindEntityTags(context.Background(), as, time.Time{}, PropAnnounced)
	if err != nil {
		return nil
	}
	var out []string
	for _, tag := range tags {
		if p, ok := tag.Property.(*general.SimpleProperty); ok {
			out = append(out, p.PropertyValue)
		}
	}
	return out
}

// An autonomous system in scope has the prefixes it announces now stored as
// its netblocks and sent on; one that is not in scope is not asked about;
// one announcing more than the catalog allows has only their number stored.
func TestAnnouncedStoresAnInScopeSystemsPrefixes(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Scope().AddASN(64500)
	sess.Scope().AddASN(64501)
	sess.Scope().AddASN(64502)

	answers := map[string]string{
		"AS64500": statAnnounced,
		"AS64501": statAnnounced,
		// an answer that says nothing about now
		"AS64502": `{"data": {"prefixes": [{"prefix": "192.0.2.0/24", "timelines": [{"endtime": "2026-12-19T16:00:00"}]}]}}`,
	}
	var asked []string
	sess.Web().Handle("GET stat.ripe.net/data/announced-prefixes/data.json", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		asked = append(asked, q.Get("resource")+" "+q.Get("sourceapp"))
		_, _ = io.WriteString(w, answers[q.Get("resource")])
	})

	r := NewRIPEstat().(*routingRecords)
	r.rlimit = rate.NewLimiter(rate.Inf, 1)
	r.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	r.catalog = semantics.RoutingRegistryCatalog()
	app := r.catalog.SourceApp

	d := &plugintest.Dispatcher{}
	event := func(n int) (*dbt.Entity, *et.Event) {
		as := sess.Asset(t, &oamnet.AutonomousSystem{Number: n})
		return as, &et.Event{Entity: as, Session: sess, Dispatcher: d}
	}

	own, e := event(64500)
	if err := r.announced(e); err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.0/24", "2001:db8::/32", "203.0.113.0/24"}
	if got := announcedBy(t, sess, own); !slices.Equal(got, want) {
		t.Fatalf("the system announces %v, want %v; asked %v", got, want, asked)
	}
	if got := announcedCount(t, sess, own); !slices.Equal(got, []string{"3"}) {
		t.Errorf("announced_prefixes = %v, want 3", got)
	}
	if !slices.Equal(asked, []string{"AS64500 " + app}) {
		t.Errorf("RIPEstat was asked %v", asked)
	}
	// each netblock is sent on, for its route objects and ROAs to be read
	var sent []string
	for _, ev := range d.Events() {
		nb, ok := ev.Entity.Asset.(*oamnet.Netblock)
		if !ok {
			t.Fatalf("%v was sent on", ev.Entity.Asset)
		}
		sent = append(sent, nb.CIDR.String()+" "+nb.Type)
	}
	slices.Sort(sent)
	if !slices.Equal(sent, []string{"192.0.2.0/24 IPv4", "2001:db8::/32 IPv6", "203.0.113.0/24 IPv4"}) {
		t.Errorf("sent on: %v", sent)
	}
	// the netblock's own routing records name the system that announces it
	nb := sess.Asset(t, &oamnet.Netblock{CIDR: netip.MustParsePrefix("192.0.2.0/24"), Type: "IPv4"})
	if in, err := sess.DB().IncomingEdges(context.Background(), nb, time.Time{}, "announces"); err != nil || len(in) != 1 {
		t.Errorf("192.0.2.0/24 is announced by %d systems (%v), want 1", len(in), err)
	}

	// within the TTL it is not asked again
	if err := r.announced(e); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 {
		t.Errorf("asked again within the TTL: %v", asked)
	}

	// a system that is not in scope: a host's or an ISP's
	other, e := event(64511)
	if err := r.announced(e); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || len(announcedBy(t, sess, other)) != 0 || len(announcedCount(t, sess, other)) != 0 {
		t.Errorf("a system out of scope was asked about: %v", asked)
	}

	// one announcing more than the catalog allows: only how many
	r.catalog.MaxAnnounced = 2
	big, e := event(64501)
	events := len(d.Events())
	if err := r.announced(e); err != nil {
		t.Fatal(err)
	}
	if got := announcedBy(t, sess, big); len(got) != 0 || len(d.Events()) != events {
		t.Errorf("a system announcing too many has %v stored", got)
	}
	if got := announcedCount(t, sess, big); !slices.Equal(got, []string{"3"}) {
		t.Errorf("announced_prefixes of the larger system = %v, want 3", got)
	}
	r.catalog.MaxAnnounced = 100

	// an answer that cannot be read stores nothing, and is asked for again
	odd, e := event(64502)
	for range 2 {
		if err := r.announced(e); err != nil {
			t.Fatal(err)
		}
	}
	if len(announcedBy(t, sess, odd)) != 0 || len(announcedCount(t, sess, odd)) != 0 {
		t.Error("an answer without a latest time was stored")
	}
	if n := len(asked); n != 4 || !strings.HasPrefix(asked[3], "AS64502 ") {
		t.Errorf("the unread answer was asked for %d times in all: %v", n-2, asked)
	}
}

// The catalog bounds how many announced prefixes are stored and cites the
// call's documentation.
func TestRoutingCatalogBoundsAnnouncedPrefixes(t *testing.T) {
	c := semantics.RoutingRegistryCatalog()
	if c.MaxAnnounced <= 0 || !slices.ContainsFunc(c.Sources, func(s string) bool {
		return strings.Contains(s, "announced-prefixes")
	}) {
		t.Errorf("max_announced %d, sources %v", c.MaxAnnounced, c.Sources)
	}
}
