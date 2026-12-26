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
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// newTXT returns the TXT handler as Start makes it.
func newTXT(d *dnsPlugin) *dnsTXT {
	return &dnsTXT{name: d.name + "-TXT", plugin: d, source: &et.Source{Name: d.name + "-TXT", Confidence: 100}}
}

// txtValues returns the TXT records stored on the entity, sorted.
func txtValues(t *testing.T, sess *plugintest.Session, ent *dbt.Entity) []string {
	t.Helper()
	tags, err := sess.DB().FindEntityTags(context.Background(), ent, time.Time{}, "dns_record")
	if err != nil {
		return nil
	}
	var out []string
	for _, tag := range tags {
		if p, ok := tag.Property.(*oamdns.DNSRecordProperty); ok && p.Header.RRType == int(dns.TypeTXT) {
			out = append(out, p.Data)
		}
	}
	slices.Sort(out)
	return out
}

// below returns the keys of the names linked below the apex, sorted.
func below(t *testing.T, sess *plugintest.Session, apex *dbt.Entity) string {
	t.Helper()
	ctx := context.Background()
	edges, err := sess.DB().OutgoingEdges(ctx, apex, time.Time{}, "node")
	if err != nil {
		return ""
	}
	var ents []*dbt.Entity
	for _, edge := range edges {
		if a, err := sess.DB().FindEntityById(ctx, edge.ToEntity.ID); err == nil {
			ents = append(ents, a)
		}
	}
	return keys(ents)
}

// A name's TXT records are stored with their strings joined as one value,
// and read back within the TTL without asking again; an alias's are not
// asked for.
func TestTXTHandlerStoresTheRecords(t *testing.T) {
	sess, fake, d := dnsSession(t)
	fake.Add(t,
		`example.com. 300 IN TXT "v=spf1 include:_spf.example.net " "-all"`,
		`example.com. 300 IN TXT "site-verification=abc123"`,
	)
	txt := newTXT(d)
	apex := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})

	e := &et.Event{Entity: apex, Session: sess, Dispatcher: &plugintest.Dispatcher{}}
	if err := txt.check(e); err != nil {
		t.Fatal(err)
	}
	want := []string{"site-verification=abc123", "v=spf1 include:_spf.example.net -all"}
	if got := txtValues(t, sess, apex); !slices.Equal(got, want) {
		t.Errorf("TXT records = %q, want %q", got, want)
	}
	if !support.HasDNSRecordType(e, int(dns.TypeTXT)) {
		t.Error("the event does not record that the name has TXT records")
	}

	asked := fake.Asked(dns.TypeTXT, "example.com")
	again := &et.Event{Entity: apex, Session: sess, Dispatcher: &plugintest.Dispatcher{}}
	if err := txt.check(again); err != nil {
		t.Fatal(err)
	}
	if n := fake.Asked(dns.TypeTXT, "example.com"); n != asked {
		t.Errorf("the second check asked again %d times", n-asked)
	}
	if !support.HasDNSRecordType(again, int(dns.TypeTXT)) {
		t.Error("the stored records were not read within the TTL")
	}

	www := sess.Asset(t, &oamdns.FQDN{Name: "www.example.com"})
	alias := &et.Event{Entity: www, Session: sess, Dispatcher: &plugintest.Dispatcher{}}
	support.AddDNSRecordType(alias, int(dns.TypeCNAME))
	if err := txt.check(alias); err != nil {
		t.Fatal(err)
	}
	if n := fake.Asked(dns.TypeTXT, "www.example.com"); n != 0 {
		t.Errorf("an alias's TXT records were asked for %d times", n)
	}
}

// A transferred zone gives the names of the zone that the scope holds, each
// once whatever its case, linked below the apex and dispatched; a name of
// another zone, and a zone outside the scope, give nothing.
func TestIngestZoneKeepsTheZonesNamesInScope(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Scope().AddDomain("example.com")
	d := NewDNS().(*dnsPlugin)
	s := NewSubs(d)
	apex := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})

	var records []dns.RR
	for _, r := range []string{
		"example.com. 300 IN SOA ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 300",
		"www.example.com. 300 IN A 192.0.2.10",
		"WWW.Example.COM. 300 IN AAAA 2001:db8::10",
		"vpn.example.com. 300 IN A 192.0.2.20",
		"intruder.example.net. 300 IN A 198.51.100.1",
		"example.com.example.net. 300 IN A 198.51.100.2",
	} {
		rr, err := dns.NewRR(r)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, rr)
	}

	disp := &plugintest.Dispatcher{}
	s.ingestZone(&et.Event{Entity: apex, Session: sess, Dispatcher: disp}, apex, "example.com", records)
	names := disp.Names()
	slices.Sort(names)
	if want := []string{"example.com", "vpn.example.com", "www.example.com"}; !slices.Equal(names, want) {
		t.Errorf("dispatched %v, want %v", names, want)
	}
	if got := below(t, sess, apex); got != "vpn.example.com,www.example.com" {
		t.Errorf("names below the apex = %q", got)
	}

	other := &plugintest.Dispatcher{}
	s.ingestZone(&et.Event{Entity: apex, Session: sess, Dispatcher: other}, apex, "example.net", records)
	if n := len(other.Events()); n != 0 {
		t.Errorf("a zone outside the scope gave %d names: %v", n, other.Names())
	}
}

// The subdomain handler asks for a name's NS and MX records at the zone
// apex, stores them, and asks for the policy names below it.
func TestSubsStoresTheApexRecords(t *testing.T) {
	sess, fake, d := dnsSession(t)
	sess.Scope().AddDomain("example.com")
	d.txt = newTXT(d)
	fake.Add(t,
		"example.com. 300 IN NS ns1.example.com.",
		"example.com. 300 IN NS ns2.example.com.",
		"example.com. 300 IN MX 10 mail.example.com.",
		`_dmarc.example.com. 300 IN TXT "v=DMARC1; p=reject"`,
		"www.example.com. 300 IN A 192.0.2.10",
	)
	s := NewSubs(d)
	sess.Asset(t, &oamdns.FQDN{Name: "example.com"})

	www := sess.Asset(t, &oamdns.FQDN{Name: "www.example.com"})
	disp := &plugintest.Dispatcher{}
	e := &et.Event{Entity: www, Session: sess, Dispatcher: disp}
	support.AddDNSRecordType(e, int(dns.TypeA))
	if err := s.check(e); err != nil {
		t.Fatal(err)
	}

	apex := d.getApex("example.com")
	if apex == nil {
		t.Fatal("example.com was not recorded as a zone apex")
	}
	if got := dnsTargets(t, sess, apex, "dns_record", d.source); got != "mail.example.com,ns1.example.com,ns2.example.com" {
		t.Errorf("the apex's records = %q", got)
	}
	dmarc := sess.Asset(t, &oamdns.FQDN{Name: "_dmarc.example.com"})
	if got := txtValues(t, sess, dmarc); !slices.Equal(got, []string{"v=DMARC1; p=reject"}) {
		t.Errorf("the DMARC policy = %q", got)
	}
	if n := len(disp.Events()); n == 0 {
		t.Error("nothing found below the apex was dispatched")
	}

	// a name already evaluated in the session is not asked about again
	asked := fake.Asked(dns.TypeNS, "example.com")
	if err := s.check(&et.Event{Entity: www, Session: sess, Dispatcher: &plugintest.Dispatcher{},
		Meta: e.Meta}); err != nil {
		t.Fatal(err)
	}
	if n := fake.Asked(dns.TypeNS, "example.com"); n != asked {
		t.Errorf("the apex was asked about again %d times", n-asked)
	}
}

// A zone with no address of its own is linked to the zone that delegates it,
// so the names below it are found from the domain.
func TestADelegatedZoneIsLinkedToItsParent(t *testing.T) {
	sess, fake, d := dnsSession(t)
	sess.Scope().AddDomain("example.com")
	d.txt = newTXT(d)
	fake.Add(t,
		"example.com. 300 IN NS ns1.example.com.",
		"zone.example.com. 300 IN NS ns1.example.com.",
		"www.zone.example.com. 300 IN A 192.0.2.10",
	)
	www := sess.Asset(t, &oamdns.FQDN{Name: "www.zone.example.com"})
	disp := &plugintest.Dispatcher{}
	e := &et.Event{Name: "www.zone.example.com", Entity: www, Session: sess, Dispatcher: disp}
	support.AddDNSRecordType(e, int(dns.TypeA))
	if err := NewSubs(d).check(e); err != nil {
		t.Fatal(err)
	}

	link := &dnsApex{name: d.name + "-Apex", plugin: d}
	for _, found := range append(disp.Events(), e) {
		if err := link.check(found); err != nil {
			t.Fatal(err)
		}
	}
	if got := below(t, sess, d.getApex("example.com")); got != "zone.example.com" {
		t.Errorf("names below example.com = %q, want the delegated zone", got)
	}
	if got := below(t, sess, d.getApex("zone.example.com")); got != "www.zone.example.com" {
		t.Errorf("names below zone.example.com = %q", got)
	}
}

// A name server or mail server of a zone in scope is investigated like a
// name in scope: its own registered domain is the one asked about.
func TestSubsInvestigatesAServerOfAZoneInScope(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	sess.Scope().AddDomain("example.com")
	s := NewSubs(NewDNS().(*dnsPlugin))

	apex := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	ns := sess.Asset(t, &oamdns.FQDN{Name: "ns1.dns.example.net"})
	if _, err := sess.DB().CreateEdge(context.Background(), &dbt.Edge{Relation: &oamdns.BasicDNSRelation{
		Name: "dns_record", Header: oamdns.RRHeader{RRType: int(dns.TypeNS), Class: 1, TTL: 300}},
		FromEntity: apex, ToEntity: ns}); err != nil {
		t.Fatal(err)
	}
	stranger := sess.Asset(t, &oamdns.FQDN{Name: "ns1.dns.example.org"})

	for _, tc := range []struct {
		ent  *dbt.Entity
		want string
	}{
		{sess.Asset(t, &oamdns.FQDN{Name: "www.example.com"}), "example.com"},
		{ns, "example.net"},
		{stranger, ""},
	} {
		if got := s.registeredDomainName(&et.Event{Entity: tc.ent, Session: sess}); got != tc.want {
			t.Errorf("%s: registered domain = %q, want %q", tc.ent.Asset.Key(), got, tc.want)
		}
	}
}
