// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

func TestCAAData(t *testing.T) {
	caa := &dns.CAA{Flag: 0, Tag: "issue", Value: "letsencrypt.org"}
	if got := caaData(caa); got != `0 issue "letsencrypt.org"` {
		t.Errorf("caaData = %q", got)
	}
}

func TestStoreCAA(t *testing.T) {
	sess := plugintest.NewSession(t)
	d := &dnsSubs{name: "DNS-Subdomains", plugin: &dnsPlugin{name: "DNS"}}
	apex := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	e := &et.Event{Session: sess}

	records := []dns.RR{
		&dns.CAA{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: 300},
			Flag: 0, Tag: "issue", Value: "letsencrypt.org"},
		&dns.CAA{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: 300},
			Flag: 0, Tag: "iodef", Value: "mailto:security@example.com"},
	}
	d.storeCAA(e, apex, "example.com", records)

	ctx := context.Background()
	tags, err := sess.DB().FindEntityTags(ctx, apex, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	var caa []string
	for _, tag := range tags {
		if p, ok := tag.Property.(*oamdns.DNSRecordProperty); ok && p.Header.RRType == int(dns.TypeCAA) {
			caa = append(caa, p.Data)
		}
	}
	if len(caa) != 2 {
		t.Fatalf("stored CAA records = %v", caa)
	}
}

func TestCAAAccountURI(t *testing.T) {
	const le = "https://acme-v02.api.letsencrypt.org/acme/acct/42"
	for _, tc := range []struct{ value, want string }{
		{"letsencrypt.org; accounturi=" + le, le},
		{"letsencrypt.org;validationmethods=dns-01; AccountURI = https://ca.example/acct/7", "https://ca.example/acct/7"},
		{"letsencrypt.org", ""},
		{"letsencrypt.org; accounturi=http://ca.example/acct/7", ""},
		{";", ""},
	} {
		if got := caaAccountURI(&dns.CAA{Tag: "issue", Value: tc.value}); got != tc.want {
			t.Errorf("%q: %q, want %q", tc.value, got, tc.want)
		}
	}
	if got := caaAccountURI(&dns.CAA{Tag: "iodef", Value: "x; accounturi=https://ca.example/acct/7"}); got != "" {
		t.Errorf("an iodef record named the account %q", got)
	}
}

// A CAA record bound to an ACME account links the apex to the account.
func TestStoreCAALinksTheAccount(t *testing.T) {
	sess := plugintest.NewSession(t)
	d := &dnsSubs{name: "DNS-Subdomains", plugin: &dnsPlugin{name: "DNS",
		source: &et.Source{Name: "DNS", Confidence: 100}}}
	apex := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	e := &et.Event{Session: sess}

	d.storeCAA(e, apex, "example.com", []dns.RR{
		&dns.CAA{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: 300},
			Flag: 0, Tag: "issue", Value: "letsencrypt.org; accounturi=https://ca.example/acct/42"},
	})

	edges, err := sess.DB().OutgoingEdges(context.Background(), apex, time.Time{}, "account_id")
	if err != nil || len(edges) != 1 {
		t.Fatalf("account_id edges = %v, %v", edges, err)
	}
}
