// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"
	"net"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
)

// soaServer starts a TCP DNS server on an ephemeral port that answers the
// zone's SOA question as the mode says: "authoritative" with the record and
// the authoritative flag, "recursive" with the record and no flag, and
// anything else with a refusal.
func soaServer(t *testing.T, zone, mode string) string {
	t.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		if mode == "refused" || !strings.EqualFold(r.Question[0].Name, zone) || r.Question[0].Qtype != dns.TypeSOA {
			m.SetRcode(r, dns.RcodeRefused)
			_ = w.WriteMsg(m)
			return
		}
		m.SetReply(r)
		m.Authoritative = mode == "authoritative"
		soa, _ := dns.NewRR(zone + " 300 IN SOA ns1.acme.com. hostmaster.acme.com. 1 7200 3600 1209600 300")
		m.Answer = []dns.RR{soa}
		_ = w.WriteMsg(m)
	})

	srv := &dns.Server{Listener: l, Handler: mux}
	go func() { _ = srv.ActivateAndServe() }()
	time.Sleep(50 * time.Millisecond) // let the server start accepting
	t.Cleanup(func() { _ = srv.Shutdown() })
	return l.Addr().String()
}

// A name server holds a zone when, asked directly, it answers with the
// zone's SOA record and the authoritative flag. A recursive answer, a
// refusal, another zone and a server that is not there do not count.
func TestAnswersWithAuthority(t *testing.T) {
	const zone = "acme-labs.org."
	for mode, want := range map[string]bool{"authoritative": true, "recursive": false, "refused": false} {
		if got := answersWithAuthority(loopback, "acme-labs.org", soaServer(t, zone, mode)); got != want {
			t.Errorf("a server that answers %s: %v, want %v", mode, got, want)
		}
	}
	if answersWithAuthority(loopback, "acme-other.org", soaServer(t, zone, "authoritative")) {
		t.Error("a server answered for a zone it does not hold")
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l.Addr().String()
	_ = l.Close()
	if answersWithAuthority(loopback, "acme-labs.org", closed) {
		t.Error("a server that is not listening answered")
	}
}

// candidateSession is a session whose scope holds acme.com and examines
// acme-labs.org, with the handler and what it needs of the plugin.
func candidateSession(t *testing.T) (*plugintest.Session, *plugintest.DNS, *dnsCandidate, *dbt.Entity) {
	t.Helper()

	sess, fake, d := dnsSession(t)
	d.subs = NewSubs(d)
	d.txt = &dnsTXT{name: d.name + "-TXT", plugin: d, source: &et.Source{Name: d.name + "-TXT", Confidence: 100}}
	sess.Scope().AddDomain("acme.com")

	apex := sess.Asset(t, &oamdns.FQDN{Name: "acme-labs.org"})
	if !sess.Scope().Examine(apex) {
		t.Fatal("the candidate was not marked for examination")
	}
	return sess, fake, newCandidate(d), apex
}

// madeUpSender names the sender asked for to rule a wildcard out, for the
// length of a test.
func madeUpSender(t *testing.T) {
	t.Helper()

	was := wildcardSender
	wildcardSender = func() string { return "acme-made-up.invalid" }
	t.Cleanup(func() { wildcardSender = was })
}

// simpleProperties returns the values of the entity's simple properties
// with the name, sorted.
func simpleProperties(t *testing.T, sess *plugintest.Session, ent *dbt.Entity, name string) []string {
	t.Helper()

	// an entity with no properties answers with an error
	tags, _ := sess.DB().FindEntityTags(context.Background(), ent, time.Time{})
	var out []string
	for _, tag := range tags {
		if p, ok := tag.Property.(*general.SimpleProperty); ok && p.PropertyName == name {
			out = append(out, p.PropertyValue)
		}
	}
	sort.Strings(out)
	return out
}

// The zone of a candidate under examination is asked for its SOA record,
// its name servers, its mail exchangers, its SPF record with what that
// includes, and its DMARC policy; its name server in scope is asked
// whether it answers for the zone; and the receiver of its DMARC reports,
// in scope, is asked whether it accepts them. What answers is stored, and
// nothing else of the candidate is asked for.
func TestCandidateZoneIsExamined(t *testing.T) {
	sess, fake, c, apex := candidateSession(t)
	fake.Add(t,
		"acme-labs.org. 300 IN SOA ns0.acme.com. hostmaster.acme.com. 1 7200 3600 1209600 300",
		"acme-labs.org. 300 IN NS ns1.acme.com.",
		"acme-labs.org. 300 IN NS ns1.acme-dns.net.",
		"ns1.acme.com. 300 IN A 192.0.2.53",
		"ns1.acme-dns.net. 300 IN A 192.0.2.54",
		"acme-labs.org. 300 IN MX 10 mail.acme.com.",
		`acme-labs.org. 300 IN TXT "v=spf1 include:_spf.acme.com -all"`,
		`_spf.acme.com. 300 IN TXT "v=spf1 include:_spf.acme-mailer.net -all"`,
		`_spf.acme-mailer.net. 300 IN TXT "v=spf1 -all"`,
		`_dmarc.acme-labs.org. 300 IN TXT "v=DMARC1; p=none; rua=mailto:dmarc@acme.com"`,
		`acme-labs.org._report._dmarc.acme.com. 300 IN TXT "v=DMARC1"`,
	)
	madeUpSender(t)
	var asked []string
	c.ask = func(_ context.Context, zone, addr string) bool {
		asked = append(asked, zone+" "+addr)
		return true
	}

	told := make(chan string, 4)
	remove := support.OnCandidateEvidence(func(_ et.Session, domain string) { told <- domain })
	defer remove()

	e := &et.Event{Entity: apex, Session: sess, Dispatcher: &plugintest.Dispatcher{}}
	if err := c.check(e); err != nil {
		t.Fatal(err)
	}

	// whoever weighs the candidate is told that its zone was examined
	select {
	case domain := <-told:
		if domain != "acme-labs.org" {
			t.Errorf("told of %q", domain)
		}
	case <-time.After(2 * time.Second):
		t.Error("nobody was told that the candidate's zone was examined")
	}
	// only the name server in scope is asked, at its address
	if !slices.Equal(asked, []string{"acme-labs.org 192.0.2.53:53"}) {
		t.Errorf("name servers asked directly: %v", asked)
	}
	if got := simpleProperties(t, sess, apex, graph.ZoneAnsweredByProp); !slices.Equal(got, []string{"ns1.acme.com"}) {
		t.Errorf("%s = %v", graph.ZoneAnsweredByProp, got)
	}
	if got := simpleProperties(t, sess, apex, graph.DMARCAcceptedByProp); !slices.Equal(got, []string{"acme.com"}) {
		t.Errorf("%s = %v", graph.DMARCAcceptedByProp, got)
	}
	// the primary server, the delegation, the mail exchanger, what the SPF
	// record includes and the reference to the receiver of the reports
	if got := dnsTargets(t, sess, apex, "dns_record", c.plugin.source); got !=
		"mail.acme.com,ns0.acme.com,ns1.acme-dns.net,ns1.acme.com" {
		t.Errorf("DNS records of the candidate = %q", got)
	}
	if got := dnsTargets(t, sess, apex, relSPFAuthorizes, c.plugin.source); got != "_spf.acme.com" {
		t.Errorf("what the candidate's SPF record includes = %q", got)
	}
	// the include tree is followed, as for a zone in scope
	if n := fake.Asked(dns.TypeTXT, "_spf.acme-mailer.net"); n == 0 {
		t.Error("the SPF include tree was not followed")
	}
	if got := dnsTargets(t, sess, apex, relDMARCReportsTo, c.plugin.source); got != "acme.com" {
		t.Errorf("DMARC report receivers = %q", got)
	}
	if got := dnsTargets(t, sess, apex, relSOARName, c.plugin.source); !strings.Contains(got, "hostmaster@acme.com") {
		t.Errorf("zone administrator = %q", got)
	}
	// the made-up sender was asked for, to rule a wildcard out
	if n := fake.Asked(dns.TypeTXT, "acme-made-up.invalid._report._dmarc.acme.com"); n == 0 {
		t.Error("no made-up sender was asked for")
	}
	// nothing but the zone's own records and the two questions about it
	for _, q := range fake.Queries() {
		if strings.Contains(q, "_tcp.") || strings.Contains(q, "AXFR") || strings.Contains(q, "CAA ") {
			t.Errorf("the candidate was asked for more than its examination: %s", q)
		}
	}

	// within the time to live the zone is not asked again
	queries := len(fake.Queries())
	if err := c.check(e); err != nil {
		t.Fatal(err)
	}
	if n := len(fake.Queries()); n != queries {
		t.Errorf("the second check asked %d more queries", n-queries)
	}
}

// A name that is not a candidate under examination, and a name below one,
// are left alone.
func TestOnlyACandidatesZoneIsExamined(t *testing.T) {
	sess, fake, c, _ := candidateSession(t)
	for _, name := range []string{"www.acme-labs.org", "acme-other.org", "www.acme.com"} {
		ent := sess.Asset(t, &oamdns.FQDN{Name: name})
		if err := c.check(&et.Event{Entity: ent, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
			t.Fatal(err)
		}
	}
	if q := fake.Queries(); len(q) != 0 {
		t.Errorf("queries for names that are not candidates: %v", q)
	}
}

// A name server that does not answer for the zone, and a receiver that
// accepts every sender's reports with a wildcard, confirm nothing.
func TestCandidateZoneWithoutConfirmation(t *testing.T) {
	sess, fake, c, apex := candidateSession(t)
	fake.Add(t,
		"acme-labs.org. 300 IN NS ns1.acme.com.",
		"ns1.acme.com. 300 IN A 192.0.2.53",
		`_dmarc.acme-labs.org. 300 IN TXT "v=DMARC1; p=none; rua=mailto:dmarc@acme.com"`,
		// the receiver's wildcard, as the fake resolver matches one: by the
		// labels after a name's first
		`*.org._report._dmarc.acme.com. 300 IN TXT "v=DMARC1"`,
		`*.invalid._report._dmarc.acme.com. 300 IN TXT "v=DMARC1"`,
	)
	madeUpSender(t)
	c.ask = func(context.Context, string, string) bool { return false }

	if err := c.check(&et.Event{Entity: apex, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
		t.Fatal(err)
	}
	if got := simpleProperties(t, sess, apex, graph.ZoneAnsweredByProp); len(got) != 0 {
		t.Errorf("a name server that does not answer for the zone was recorded: %v", got)
	}
	if got := simpleProperties(t, sess, apex, graph.DMARCAcceptedByProp); len(got) != 0 {
		t.Errorf("a wildcard acceptance was recorded: %v", got)
	}
	// the candidate's own reference is still stored
	if got := dnsTargets(t, sess, apex, relDMARCReportsTo, c.plugin.source); got != "acme.com" {
		t.Errorf("DMARC report receivers = %q", got)
	}
}
