// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package reputation

import (
	"bytes"
	"context"
	"log/slog"
	"net"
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
	oamnet "github.com/owasp-amass/open-asset-model/network"
)

func listings(t *testing.T, sess *plugintest.Session, ent *dbt.Entity) []string {
	t.Helper()

	tags, err := sess.DB().FindEntityTags(context.Background(), ent, time.Time{}, PropListing)
	if err != nil {
		return nil
	}
	var out []string
	for _, tag := range tags {
		out = append(out, tag.Property.Value())
	}
	slices.Sort(out)
	return out
}

// Each feed format is read, comments and private space are skipped, and
// addresses and netblocks are matched against the ranges.
func TestFeedsMatchAddressesAndNetblocks(t *testing.T) {
	sess := plugintest.NewSession(t)
	web := sess.Web()
	web.Reply("GET www.spamhaus.org/drop/drop_v4.json", http.StatusOK,
		`{"cidr":"198.51.100.0/24","sblid":"SBL1","rir":"arin"}`+"\n"+`{"type":"metadata","records":1}`)
	web.Reply("GET www.spamhaus.org/drop/drop_v6.json", http.StatusOK, `{"type":"metadata","records":0}`)
	web.Reply("GET check.torproject.org/torbulkexitlist", http.StatusOK, "203.0.113.7\n")
	web.Reply("GET raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset", http.StatusOK,
		"# FireHOL level 1\n10.0.0.0/8\n192.0.2.0/24\n198.51.100.128/25\n")

	// every publisher's plugin, as the engine runs them
	dir := t.TempDir()
	var buf bytes.Buffer
	var rs []*reputation
	for _, newPlugin := range Plugins() {
		r := newPlugin().(*reputation)
		r.log = slog.New(slog.NewTextHandler(&buf, nil)).With("name", r.name)
		r.dir = dir
		r.feeds = newFeeds(semantics.ReputationFeedCatalog(), r.name, dir)
		rs = append(rs, r)
	}
	if len(rs) != 3 {
		t.Fatalf("publishers = %d", len(rs))
	}
	address := func(r *reputation) func(*et.Event) error { return r.checkAddress }
	netblock := func(r *reputation) func(*et.Event) error { return r.checkNetblock }

	check := func(ent *dbt.Entity, fn func(*reputation) func(*et.Event) error) []string {
		for _, r := range rs {
			if err := fn(r)(&et.Event{Entity: ent, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
				t.Fatal(err)
			}
		}
		return listings(t, sess, ent)
	}
	ip := func(s string) *dbt.Entity {
		return sess.Asset(t, &oamnet.IPAddress{Address: netip.MustParseAddr(s), Type: "IPv4"})
	}
	nb := func(s string) *dbt.Entity {
		return sess.Asset(t, &oamnet.Netblock{CIDR: netip.MustParsePrefix(s), Type: "IPv4"})
	}

	if got := check(ip("198.51.100.200"), address); !slices.Equal(got, []string{"firehol-level1",
		"spamhaus-drop"}) {
		t.Errorf("an address on two feeds: %v", got)
	}
	if got := check(ip("203.0.113.7"), address); !slices.Equal(got, []string{"tor-exit"}) {
		t.Errorf("a Tor exit: %v", got)
	}
	if got := check(ip("10.1.2.3"), address); len(got) != 0 {
		t.Errorf("private space was flagged: %v", got)
	}
	if got := check(nb("198.51.100.0/23"), netblock); !slices.Equal(got, []string{"firehol-level1",
		"spamhaus-drop"}) {
		t.Errorf("a netblock holding listed ranges: %v", got)
	}
	if got := check(nb("198.51.100.0/26"), netblock); !slices.Equal(got, []string{"spamhaus-drop"}) {
		t.Errorf("a netblock inside a listed range: %v", got)
	}
	if got := check(nb("203.0.113.0/25"), netblock); !slices.Equal(got, []string{"tor-exit"}) {
		t.Errorf("a netblock holding a Tor exit: %v", got)
	}

	// within the refresh period the feeds are not downloaded again
	before := len(web.Requests())
	_ = check(ip("198.51.100.1"), address)
	if len(web.Requests()) != before {
		t.Errorf("downloaded again: %v", web.Requests()[before:])
	}

	// each publisher's summary line counts what it checked and what was on
	// its lists
	for _, r := range rs {
		r.summary.FlushAll()
	}
	out := buf.String()
	for name, listed := range map[string]string{"Spamhaus-DROP": "4", "Tor-Exit-List": "2", "FireHOL": "2"} {
		want := "addresses=4 netblocks=3 listed=" + listed
		if !slices.ContainsFunc(strings.Split(out, "\n"), func(line string) bool {
			return strings.Contains(line, `msg="reputation lists checked"`) &&
				strings.Contains(line, "name="+name+" ") && strings.HasSuffix(line, want)
		}) {
			t.Errorf("%s: no summary line with %q in:\n%s", name, want, out)
		}
	}
}

// A list that cannot be downloaded is asked for once, not again with every
// address, and is read when it can be had after the wait.
func TestFailedDownloadIsNotRepeated(t *testing.T) {
	sess := plugintest.NewSession(t)
	web := sess.Web()
	web.Reply("GET check.torproject.org/torbulkexitlist", http.StatusOK, "203.0.113.7\n")
	web.Down("check.torproject.org")

	var buf bytes.Buffer
	r := newPublisher("Tor-Exit-List")
	r.log = slog.New(slog.NewTextHandler(&buf, nil))
	r.dir = t.TempDir()
	r.feeds = newFeeds(semantics.ReputationFeedCatalog(), r.name, r.dir)
	if len(r.feeds) != 1 {
		t.Fatalf("feeds = %d", len(r.feeds))
	}

	exit := sess.Asset(t, &oamnet.IPAddress{Address: netip.MustParseAddr("203.0.113.7"), Type: "IPv4"})
	e := &et.Event{Entity: exit, Session: sess, Dispatcher: &plugintest.Dispatcher{}}
	for range 3 {
		if err := r.checkAddress(e); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(web.Requests()); n != 1 {
		t.Errorf("the list was asked for %d times while it could not be had, want 1: %v", n, web.Requests())
	}
	if n := strings.Count(buf.String(), "reputation list download failed"); n != 1 {
		t.Errorf("the failure was logged %d times, want 1:\n%s", n, buf.String())
	}
	if got := listings(t, sess, exit); len(got) != 0 {
		t.Errorf("listed without a list: %v", got)
	}

	// the wait is over and the site answers
	web.Up("check.torproject.org")
	r.feeds[0].failed = time.Now().Add(-retryAfter)
	if err := r.checkAddress(e); err != nil {
		t.Fatal(err)
	}
	if got := listings(t, sess, exit); !slices.Equal(got, []string{"tor-exit"}) {
		t.Errorf("after the wait: %v", got)
	}

	r.summary.FlushAll()
	if out := buf.String(); !strings.Contains(out, "addresses=1 listed=1 no_list=3") {
		t.Errorf("summary: %s", out)
	}
}

func TestListedRange(t *testing.T) {
	for in, want := range map[string]string{"198.51.100.7": "198.51.100.7/32", "2001:db8::/32": "2001:db8::/32",
		"192.168.0.0/16": "", "203.0.113.0/24": "203.0.113.0/24", "bogus": ""} {
		got := ""
		if n := listedRange(in); n != nil {
			got = n.String()
		}
		if got != want {
			t.Errorf("listedRange(%q) = %q, want %q", in, got, want)
		}
	}
	if !covers(mustNet("198.51.100.0/24"), mustNet("198.51.100.0/26")) ||
		covers(mustNet("198.51.100.0/26"), mustNet("198.51.100.0/24")) {
		t.Error("covers")
	}
}

func mustNet(s string) *net.IPNet {
	_, n, _ := net.ParseCIDR(s)
	return n
}

// Each publisher is its own plugin, reading only its own feeds.
func TestPluginsPerPublisher(t *testing.T) {
	feeds := map[string]int{}
	for _, newPlugin := range Plugins() {
		r := newPlugin().(*reputation)
		feeds[r.Name()] = len(r.feeds)
	}
	if feeds["Spamhaus-DROP"] != 2 || feeds["Tor-Exit-List"] != 1 || feeds["FireHOL"] != 1 || len(feeds) != 3 {
		t.Errorf("publishers' feeds = %v", feeds)
	}
}
