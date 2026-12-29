// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// For an address in scope, a host its PTR record names outside the scope is
// asked for its address, and the record is stored when it points back at
// the address. A host that resolves elsewhere gets no record.
func TestReverseHandlerConfirmsAnOutsideName(t *testing.T) {
	sess, fake, d := dnsSession(t)
	fake.Add(t, "7.113.0.203.in-addr.arpa. 300 IN PTR mail.example.net.",
		"mail.example.net. 300 IN A 203.0.113.7",
		"8.113.0.203.in-addr.arpa. 300 IN PTR other.example.org.",
		"other.example.org. 300 IN A 198.51.100.9")
	sess.Scope().AddCIDR("203.0.113.0/24")
	rev := NewReverse(d)

	for _, a := range []string{"203.0.113.7", "203.0.113.8"} {
		addr := sess.Asset(t, ipAddr(a))
		if err := rev.check(&et.Event{Entity: addr, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
			t.Fatal(err)
		}
	}

	confirmed := sess.Asset(t, &oamdns.FQDN{Name: "mail.example.net"})
	if got := dnsTargets(t, sess, confirmed, "dns_record", d.source); got != "203.0.113.7" {
		t.Errorf("the confirmed host's address record leads to %q, want 203.0.113.7", got)
	}
	elsewhere := sess.Asset(t, &oamdns.FQDN{Name: "other.example.org"})
	if got := dnsTargets(t, sess, elsewhere, "dns_record", d.source); got != "" {
		t.Errorf("a host that resolves elsewhere got the record %q", got)
	}
}

// An address out of scope says nothing about the scope, and a name in scope
// is resolved by the IP handler: neither is asked about here.
func TestReverseHandlerConfirmsOnlyWhatBearsOnScope(t *testing.T) {
	sess, fake, d := dnsSession(t)
	fake.Add(t, "7.113.0.203.in-addr.arpa. 300 IN PTR mail.example.net.",
		"mail.example.net. 300 IN A 203.0.113.7",
		"200.113.0.203.in-addr.arpa. 300 IN PTR www.example.com.",
		"www.example.com. 300 IN A 203.0.113.200")
	sess.Scope().AddCIDR("203.0.113.128/25")
	sess.Scope().AddDomain("example.com")
	rev := NewReverse(d)

	for _, a := range []string{"203.0.113.7", "203.0.113.200"} {
		addr := sess.Asset(t, ipAddr(a))
		if err := rev.check(&et.Event{Entity: addr, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"mail.example.net", "www.example.com"} {
		if n := fake.Asked(dns.TypeA, name); n != 0 {
			t.Errorf("%s was asked for its address %d times", name, n)
		}
	}
	if !slices.ContainsFunc(fake.Queries(), func(q string) bool {
		return strings.Contains(q, "200.113.0.203.in-addr.arpa")
	}) {
		t.Errorf("the address in scope was not asked for its PTR record: %v", fake.Queries())
	}
}

// No more than maxForwardChecks names of one registered domain are asked in
// a session, however many addresses name its hosts.
func TestReverseHandlerBoundsForwardChecks(t *testing.T) {
	sess, fake, d := dnsSession(t)
	sess.Scope().AddCIDR("203.0.113.0/24")
	rev := NewReverse(d)

	const hosts = maxForwardChecks + 3
	for i := 1; i <= hosts; i++ {
		fake.Add(t, fmt.Sprintf("%d.113.0.203.in-addr.arpa. 300 IN PTR host%d.example.net.", i, i),
			fmt.Sprintf("host%d.example.net. 300 IN A 203.0.113.%d", i, i))
	}
	for i := 1; i <= hosts; i++ {
		addr := sess.Asset(t, ipAddr(fmt.Sprintf("203.0.113.%d", i)))
		if err := rev.check(&et.Event{Entity: addr, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
			t.Fatal(err)
		}
	}

	// The bound is on names: one that is asked again, because its answer
	// was slow to come, is still one name.
	var asked int
	for i := 1; i <= hosts; i++ {
		if fake.Asked(dns.TypeA, fmt.Sprintf("host%d.example.net", i)) > 0 {
			asked++
		}
	}
	if asked != maxForwardChecks {
		t.Errorf("%d names of one domain were asked for their address, want %d", asked, maxForwardChecks)
	}
}

// A name no registry holds has no zone in the public DNS, so it is not
// asked for its address, whatever the reverse zone calls the address.
func TestReverseHandlerDoesNotAskAnInternalName(t *testing.T) {
	sess, fake, d := dnsSession(t)
	fake.Add(t, "9.113.0.203.in-addr.arpa. 300 IN PTR printer.acme.local.",
		"printer.acme.local. 300 IN A 203.0.113.9")
	sess.Scope().AddCIDR("203.0.113.0/24")
	rev := NewReverse(d)

	addr := sess.Asset(t, ipAddr("203.0.113.9"))
	if err := rev.check(&et.Event{Entity: addr, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
		t.Fatal(err)
	}
	if n := fake.Asked(dns.TypeA, "printer.acme.local"); n != 0 {
		t.Errorf("an internal name was asked for its address %d times", n)
	}
}
