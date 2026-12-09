// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mnemonic

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	"golang.org/x/time/rate"
)

func mnemonicSession(t *testing.T, status int, body string) (*mnemonic, *plugintest.Session, *dbt.Entity) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	sess.Scope().Add(&oamdns.FQDN{Name: "acme.com"})
	sess.Scope().Add(&oamnet.Netblock{CIDR: netip.MustParsePrefix("192.0.2.0/24"), Type: "IPv4"})
	sess.Web().Reply("GET api.mnemonic.no/pdns/v3/192.0.2.10", status, body)

	p := NewMnemonic().(*mnemonic)
	p.rlimit = rate.NewLimiter(rate.Inf, 1)
	p.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	p.now = func() time.Time { return now }
	ip := sess.Asset(t, &oamnet.IPAddress{Address: netip.MustParseAddr("192.0.2.10"), Type: "IPv4"})
	return p, sess, ip
}

func fqdnStored(t *testing.T, sess *plugintest.Session, name string) *dbt.Entity {
	t.Helper()
	ents, err := sess.DB().FindEntitiesByContent(sess.Ctx(), oam.FQDN, time.Time{}, 1, dbt.ContentFilters{"name": name})
	if err != nil || len(ents) != 1 {
		return nil
	}
	return ents[0]
}

// A name in scope is stored and dispatched; a recent name outside the scope
// is stored with its address record; an old one, and a record of another
// type, are not.
func TestMnemonicNamesOfAnAddress(t *testing.T) {
	recent := time.Date(2026, 5, 20, 0, 0, 0, 0, time.UTC).UnixMilli()
	old := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
	body := fmt.Sprintf(`{"responseCode":200,"data":[
	 {"rrtype":"a","query":"www.acme.com","answer":"192.0.2.10","lastSeenTimestamp":%[1]d},
	 {"rrtype":"a","query":"shop.acme-partner.org","answer":"192.0.2.10","lastSeenTimestamp":%[1]d},
	 {"rrtype":"a","query":"old.example.org","answer":"192.0.2.10","lastSeenTimestamp":%[2]d},
	 {"rrtype":"mx","query":"acme-mail.example","answer":"192.0.2.10","lastSeenTimestamp":%[1]d}]}`, recent, old)
	p, sess, ip := mnemonicSession(t, http.StatusOK, body)
	d := &plugintest.Dispatcher{}
	if err := p.check(&et.Event{Entity: ip, Session: sess, Dispatcher: d}, "Mnemonic-PDNS-Handler"); err != nil {
		t.Fatal(err)
	}

	if fqdnStored(t, sess, "www.acme.com") == nil {
		t.Error("the name in scope was not stored")
	}
	partner := fqdnStored(t, sess, "shop.acme-partner.org")
	if partner == nil {
		t.Fatal("the recent name outside the scope was not stored")
	}
	edges, err := sess.DB().OutgoingEdges(context.Background(), partner, time.Time{}, "dns_record")
	if err != nil || len(edges) != 1 || edges[0].ToEntity.ID != ip.ID {
		t.Errorf("the address record was not stored: %v, %v", edges, err)
	}
	for _, name := range []string{"old.example.org", "acme-mail.example"} {
		if fqdnStored(t, sess, name) != nil {
			t.Errorf("%s was stored", name)
		}
	}
}

// When mnemonic says its resource limit is reached, the collector waits as
// long as it says before asking again.
func TestMnemonicWaitsOutTheLimit(t *testing.T) {
	p, sess, ip := mnemonicSession(t, http.StatusPaymentRequired,
		`{"responseCode":402,"data":null,"metaData":{"millisUntilResourcesAvailable":600000}}`)
	e := &et.Event{Entity: ip, Session: sess, Dispatcher: &plugintest.Dispatcher{}}
	_ = p.check(e, "Mnemonic-PDNS-Handler")
	if !p.limited() {
		t.Fatal("the limit was not kept")
	}
	sent := len(sess.Web().Requests())
	_ = p.check(e, "Mnemonic-PDNS-Handler")
	if len(sess.Web().Requests()) != sent {
		t.Error("mnemonic was asked again before the limit lifted")
	}
}
