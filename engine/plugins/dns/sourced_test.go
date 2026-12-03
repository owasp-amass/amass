// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// carries reports whether the stored asset of the type, found by the field's
// value, has the source among its sources.
func carries(t *testing.T, sess *plugintest.Session, atype oam.AssetType, field, value string, src *et.Source) bool {
	t.Helper()

	ctx := context.Background()
	ents, err := sess.DB().FindEntitiesByContent(ctx, atype, time.Time{}, 1, dbt.ContentFilters{field: value})
	if err != nil || len(ents) != 1 {
		t.Fatalf("%s %s is not stored: %v", atype, value, err)
	}
	tags, _ := sess.DB().FindEntityTags(ctx, ents[0], time.Time{}, src.Name)
	return len(tags) > 0
}

// What a DNS answer names carries the DNS plugin as a source, not only the
// record that leads to it: the addresses of a name, an address's reverse
// name, and the host its PTR record names.
func TestDNSAnswersTagTheAssetsTheyName(t *testing.T) {
	sess, fake, d := dnsSession(t)
	fake.Add(t, "www.example.com. 300 IN A 203.0.113.10",
		"7.113.0.203.in-addr.arpa. 300 IN PTR mail.example.com.")

	ip := newIP(d)
	www := sess.Asset(t, &oamdns.FQDN{Name: "www.example.com"})
	if err := ip.check(&et.Event{Entity: www, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
		t.Fatal(err)
	}
	if !carries(t, sess, oam.IPAddress, "address", "203.0.113.10", ip.source) {
		t.Errorf("the address a name resolved to does not carry %s", ip.source.Name)
	}

	rev := NewReverse(d)
	addr := sess.Asset(t, ipAddr("203.0.113.7"))
	if err := rev.check(&et.Event{Entity: addr, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"7.113.0.203.in-addr.arpa", "mail.example.com"} {
		if !carries(t, sess, oam.FQDN, "name", name, d.source) {
			t.Errorf("%s does not carry %s", name, d.source.Name)
		}
	}
}
