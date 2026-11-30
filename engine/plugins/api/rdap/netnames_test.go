// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package rdap

import (
	"context"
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
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/general"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
)

const netNameResults = `{"ipSearchResults":[` +
	`{"objectClassName":"ip network","handle":"NET-198-51-100-0-1","startAddress":"198.51.100.0",` +
	`"endAddress":"198.51.100.255","name":"EXISP-EXAMPLE-02","type":"ASSIGNMENT","port43":"whois.arin.net",` +
	`"cidr0_cidrs":[{"v4prefix":"198.51.100.0","length":24}],` + rdapEvents + `},` +
	`{"objectClassName":"ip network","handle":"NET-203-0-113-0-1","startAddress":"203.0.113.0",` +
	`"endAddress":"203.0.113.127","name":"EXISP-EXAMPLE-03","type":"ASSIGNMENT","port43":"whois.arin.net",` +
	`"cidr0_cidrs":[{"v4prefix":"203.0.113.0","length":25},{"v4prefix":"203.0.113.9","length":24}],` +
	rdapEvents + `}]}`

func netNameRecord(t *testing.T, sess *plugintest.Session, cidr, name, whois string) *dbt.Entity {
	t.Helper()
	p := netip.MustParsePrefix(cidr)
	last := p.Addr()
	for a := p.Addr(); p.Contains(a); a = a.Next() {
		last = a
	}
	return sess.Asset(t, &oamreg.IPNetRecord{CIDR: p,
		Handle: "NET-" + name + "-" + whois, StartAddress: p.Addr(),
		EndAddress: last, Type: "IPv4", Name: name, WhoisServer: whois,
		CreatedDate: "2001-02-03T04:05:06Z", UpdatedDate: "2024-06-01T12:00:00Z"})
}

func searches(sess *plugintest.Session) int {
	n := 0
	for _, r := range sess.Web().Requests() {
		if strings.Contains(r, "/registry/ips") {
			n++
		}
	}
	return n
}

func netNameProperty(t *testing.T, sess *plugintest.Session, ent *dbt.Entity) string {
	t.Helper()
	tags, _ := sess.DB().FindEntityTags(context.Background(), ent, time.Time{})
	for _, tag := range tags {
		if p, ok := tag.Property.(*general.SimpleProperty); ok && p.PropertyName == semantics.NetNameSearchProperty {
			return p.PropertyValue
		}
	}
	return ""
}

// A record named for a domain in scope searches the registry once for the
// networks named like it, and each network found is stored with its record,
// which carries the search pattern.
func TestNetNamesSearch(t *testing.T) {
	rd, sess := newTestRDAP(t)
	sess.Web().Reply("GET rdap.arin.net/registry/ips", http.StatusOK, netNameResults)
	n := newNetNames(rd)

	rec := netNameRecord(t, sess, "192.0.2.0/24", "EXISP-EXAMPLE-01", "whois.arin.net")
	for range 2 {
		if err := n.check(&et.Event{Entity: rec, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
			t.Fatal(err)
		}
	}
	if got := searches(sess); got != 1 {
		t.Fatalf("searched %d times, want once: %v", got, sess.Web().Requests())
	}
	if !slices.ContainsFunc(sess.Web().Requests(), func(r string) bool {
		return strings.Contains(r, "name=EXISP-EXAMPLE-%2A")
	}) {
		t.Errorf("requests %v", sess.Web().Requests())
	}
	if got := netNameProperty(t, sess, rec); got != "EXISP-EXAMPLE-*" {
		t.Errorf("the searched record carries %q", got)
	}

	ctx := context.Background()
	for cidr, name := range map[string]string{"198.51.100.0/24": "EXISP-EXAMPLE-02", "203.0.113.0/25": "EXISP-EXAMPLE-03"} {
		blocks, err := sess.DB().FindEntitiesByContent(ctx, oam.Netblock, time.Time{}, 0,
			dbt.ContentFilters{"cidr": cidr})
		if err != nil || len(blocks) != 1 {
			t.Fatalf("netblock %s: %v, %v", cidr, blocks, err)
		}
		recs := outgoing(t, sess, blocks[0], "registration")
		if len(recs) != 1 {
			t.Fatalf("%s has %d records", cidr, len(recs))
		}
		if r, ok := recs[0].Asset.(*oamreg.IPNetRecord); !ok || r.Name != name {
			t.Errorf("%s record %+v", cidr, recs[0].Asset)
		}
		if got := netNameProperty(t, sess, recs[0]); got != "EXISP-EXAMPLE-*" {
			t.Errorf("%s record carries %q", cidr, got)
		}
	}
	// a block whose address is not its prefix's start is malformed
	if blocks, _ := sess.DB().FindEntitiesByContent(ctx, oam.Netblock, time.Time{}, 0,
		dbt.ContentFilters{"cidr": "203.0.113.0/24"}); len(blocks) != 0 {
		t.Error("a malformed cidr0 block was stored")
	}
}

// A record whose name names no domain in scope, one whose name only contains
// the label inside a word, and one from another registry ask nothing.
func TestNetNamesSkips(t *testing.T) {
	rd, sess := newTestRDAP(t)
	sess.Web().Reply("GET rdap.arin.net/registry/ips", http.StatusOK, netNameResults)
	n := newNetNames(rd)

	for _, r := range []struct{ cidr, name, whois string }{
		{"192.0.2.0/26", "EXISP-OTHER-01", "whois.arin.net"},
		{"192.0.2.64/26", "EXISP-EXAMPLE-01", "whois.example.net"},
		{"192.0.2.128/26", "EXAMPLENET-01", "whois.arin.net"},
	} {
		rec := netNameRecord(t, sess, r.cidr, r.name, r.whois)
		if err := n.check(&et.Event{Entity: rec, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
			t.Fatal(err)
		}
	}
	if got := searches(sess); got != 0 {
		t.Errorf("searched %d times: %v", got, sess.Web().Requests())
	}
}
