// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
)

const testDigest = "1f987cc6583e92df0890718c42e6b8e3ab1d9a2ed16f6c4b8b7e3b1d2c3a4f5e"

func TestDSData(t *testing.T) {
	ds := &dns.DS{KeyTag: 2371, Algorithm: 13, DigestType: 2, Digest: testDigest}
	if got := dsData(ds); got != "2371 13 2 1F987CC6583E92DF0890718C42E6B8E3AB1D9A2ED16F6C4B8B7E3B1D2C3A4F5E" {
		t.Errorf("dsData = %q", got)
	}
}

// apexDNSSEC returns the DS records and dnssec_delegation values stored on an
// apex.
func apexDNSSEC(t *testing.T, ctx context.Context, e *et.Event, apex *dbt.Entity) ([]string, []string) {
	t.Helper()

	// an entity with no properties answers with an error
	tags, _ := e.Session.DB().FindEntityTags(ctx, apex, time.Time{})
	var ds, delegation []string
	for _, tag := range tags {
		switch p := tag.Property.(type) {
		case *oamdns.DNSRecordProperty:
			if p.Header.RRType == int(dns.TypeDS) {
				ds = append(ds, p.Data)
			}
		case *general.SimpleProperty:
			if p.PropertyName == PropDNSSECDelegation {
				delegation = append(delegation, p.PropertyValue)
			}
		}
	}
	return ds, delegation
}

func TestQueryDS(t *testing.T) {
	sess, fake, p := dnsSession(t)
	fake.Add(t,
		"example.com. 300 IN DS 2371 13 2 "+testDigest,
		"example.net. 300 IN A 192.0.2.1",
	)
	d := NewSubs(p)
	e := &et.Event{Session: sess}
	ctx := context.Background()

	signed := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	d.queryDS(e, signed, "example.com")
	ds, delegation := apexDNSSEC(t, ctx, e, signed)
	if len(ds) != 1 || ds[0][:10] != "2371 13 2 " || !slices.Equal(delegation, []string{dnssecSigned}) {
		t.Errorf("signed apex: DS %v, delegation %v", ds, delegation)
	}

	// a zone whose parent answers with no DS is recorded unsigned
	unsigned := sess.Asset(t, &oamdns.FQDN{Name: "example.net"})
	d.queryDS(e, unsigned, "example.net")
	ds, delegation = apexDNSSEC(t, ctx, e, unsigned)
	if len(ds) != 0 || !slices.Equal(delegation, []string{dnssecUnsigned}) {
		t.Errorf("unsigned apex: DS %v, delegation %v", ds, delegation)
	}

	// a zone that does not answer records nothing
	fake.Fail("example.org")
	silent := sess.Asset(t, &oamdns.FQDN{Name: "example.org"})
	d.queryDS(e, silent, "example.org")
	if ds, delegation = apexDNSSEC(t, ctx, e, silent); len(ds) != 0 || len(delegation) != 0 {
		t.Errorf("failed query: DS %v, delegation %v", ds, delegation)
	}
}
