// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/amass/v6/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v6/engine/plugins/support"
	et "github.com/owasp-amass/amass/v6/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamnet "github.com/owasp-amass/open-asset-model/network"
)

// A sweep outside the scope stores no address: it keeps the names in scope
// that the addresses' reverse DNS gives and DNS answers for.
func TestSubmitSweptOutOfScopeKeepsOnlyTheNames(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Scope().AddDomain("example.com")
	fake := sess.DNS(t)
	fake.Add(t,
		"5.100.51.198.in-addr.arpa. 300 IN PTR vpn.example.com.",
		"vpn.example.com. 300 IN A 198.51.100.5",
		"6.100.51.198.in-addr.arpa. 300 IN PTR gone.example.com.",
		"7.100.51.198.in-addr.arpa. 300 IN PTR www.example.org.",
		"www.example.org. 300 IN A 198.51.100.7",
	)

	disp := &plugintest.Dispatcher{}
	e := &et.Event{Session: sess, Dispatcher: disp}
	src := &et.Source{Name: "DNS", Confidence: 100}
	for range 2 {
		for _, a := range []string{"198.51.100.5", "198.51.100.6", "198.51.100.7", "198.51.100.8", "10.0.0.1"} {
			support.SubmitSwept(e, &oamnet.IPAddress{Address: netip.MustParseAddr(a), Type: "IPv4"}, src)
		}
	}
	deadline := time.Now().Add(20 * time.Second)
	for sess.Stats().Background() > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	if got := disp.Names(); len(got) != 1 || got[0] != "vpn.example.com" {
		t.Errorf("worked on %v, want vpn.example.com alone", got)
	}
	ips, err := sess.DB().FindEntitiesByType(sess.Ctx(), oam.IPAddress, time.Time{}, 0)
	if err == nil && len(ips) != 0 {
		t.Errorf("%d addresses out of scope were stored", len(ips))
	}
	names, _ := sess.DB().FindEntitiesByContent(sess.Ctx(), oam.FQDN, time.Time{}, 0,
		dbt.ContentFilters{"name": "gone.example.com"})
	if len(names) != 0 {
		t.Error("a name DNS has no answer for was stored")
	}
	if n := fake.Asked(dns.TypePTR, "5.100.51.198.in-addr.arpa"); n != 1 {
		t.Errorf("one address was asked for its name %d times", n)
	}
	if n := fake.Asked(dns.TypePTR, "1.0.0.10.in-addr.arpa"); n != 0 {
		t.Error("a private address was asked for its name")
	}
}
