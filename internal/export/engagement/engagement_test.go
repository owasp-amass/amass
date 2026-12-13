// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package engagement

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sample = `name: Q1 external test
from: 2026-12-01
until: 2026-12-19
in:
  - owasp.org
  - "*.owasp.org"
  - 192.0.2.0/24
  - 2001:db8::/32
  - 198.51.100.7
  - AS64496
out:
  - dev.owasp.org
  - "*.lab.owasp.org"
  - 192.0.2.128/25
  - AS64500
`

func addr(v, asn string) Address { return Address{Addr: netip.MustParseAddr(v), ASN: asn} }

// A name is in when an in entry names it, out when an out entry names it
// or covers an address it points at, and otherwise not listed; a name
// entry is that one name unless it starts with "*.".
func TestHost(t *testing.T) {
	s, err := Parse([]byte(sample), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if s.Name != "Q1 external test" || !s.NamesSystems() {
		t.Errorf("the scope: %+v", s)
	}
	for _, c := range []struct {
		name     string
		pointsAt []Address
		want     Verdict
	}{
		{"owasp.org", nil, In},
		{"WWW.OWASP.ORG.", nil, In},
		{"a.b.owasp.org", nil, In},
		{"dev.owasp.org", nil, Out},
		// an out name is that one name
		{"api.dev.owasp.org", nil, In},
		{"x.lab.owasp.org", nil, Out},
		{"lab.owasp.org", nil, In},
		{"notowasp.org", nil, Unlisted},
		{"owasp.org.example", nil, Unlisted},
		// out wins over in, through an address too
		{"app.owasp.org", []Address{addr("192.0.2.130", "")}, Out},
		{"cdn.owasp.org", []Address{addr("203.0.113.9", "64500")}, Out},
		// an address no entry covers does not put its name out
		{"www.owasp.org", []Address{addr("203.0.113.9", "64499")}, In},
	} {
		if got := s.Host(c.name, c.pointsAt); got != c.want {
			t.Errorf("%s pointing at %v: %d, want %d", c.name, c.pointsAt, got, c.want)
		}
	}
}

// An address is in only when an in entry covers it, by address, network
// or autonomous system; a network is in when all of it is, and out when
// any of it is.
func TestAddressAndNetwork(t *testing.T) {
	s, err := Parse([]byte(sample), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		addr, asn string
		want      Verdict
	}{
		{"192.0.2.7", "", In},
		{"192.0.2.200", "", Out},
		{"198.51.100.7", "", In},
		{"198.51.100.8", "", Unlisted},
		{"::ffff:198.51.100.7", "", In},
		{"2001:db8::1", "", In},
		{"2001:db9::1", "", Unlisted},
		{"203.0.113.5", "64496", In},
		{"203.0.113.5", "64499", Unlisted},
		{"192.0.2.7", "64500", Out},
	} {
		if got := s.Address(addr(c.addr, c.asn)); got != c.want {
			t.Errorf("%s in AS%s: %d, want %d", c.addr, c.asn, got, c.want)
		}
	}
	for _, c := range []struct {
		net, asn string
		want     Verdict
	}{
		{"192.0.2.0/26", "", In},
		{"192.0.2.0/24", "", Out},
		{"192.0.2.192/26", "", Out},
		{"192.0.0.0/16", "", Out},
		{"198.51.100.0/24", "", Unlisted},
		{"198.51.100.7/32", "", In},
		{"203.0.113.0/24", "64496", In},
		{"203.0.113.0/24", "64500", Out},
		{"2001:db8:1::/48", "", In},
	} {
		if got := s.Network(netip.MustParsePrefix(c.net), c.asn); got != c.want {
			t.Errorf("%s in AS%s: %d, want %d", c.net, c.asn, got, c.want)
		}
	}
}

// No scope allows everything, and a file with no in entries everything
// its out entries do not cover.
func TestNoScopeAndNoIn(t *testing.T) {
	var none *Scope
	if none.Host("owasp.org", nil) != In || none.Address(addr("192.0.2.1", "")) != In ||
		none.Network(netip.MustParsePrefix("192.0.2.0/24"), "") != In || none.Open(time.Now()) != nil ||
		none.NamesSystems() {
		t.Error("no scope refused something")
	}
	s, err := Parse([]byte("out:\n  - dev.owasp.org\n  - 192.0.2.128/25\n"), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if s.Host("www.owasp.org", nil) != In || s.Host("dev.owasp.org", nil) != Out ||
		s.Address(addr("203.0.113.9", "")) != In || s.Address(addr("192.0.2.129", "")) != Out ||
		s.Network(netip.MustParsePrefix("192.0.2.0/24"), "") != Out || s.NamesSystems() {
		t.Error("a file of out entries alone")
	}
}

// The engagement's dates are whole days of the zone they are read in, or
// exact times; outside them the scope is not open, and says which date.
func TestOpen(t *testing.T) {
	zone := time.FixedZone("east", -5*3600)
	s, err := Parse([]byte(sample), zone)
	if err != nil {
		t.Fatal(err)
	}
	at := func(v string) time.Time {
		parsed, err := time.Parse(time.RFC3339, v)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	for when, want := range map[string]string{
		"2026-11-30T23:59:59-05:00": "the engagement Q1 external test has not started: its scope file gives from 2026-12-01",
		"2026-12-01T00:00:00-05:00": "",
		"2026-12-19T23:59:59-05:00": "",
		"2026-12-20T00:00:00-05:00": "the engagement Q1 external test is over: its scope file gives until 2026-12-19",
	} {
		err := s.Open(at(when))
		if (err == nil) != (want == "") || (err != nil && err.Error() != want) {
			t.Errorf("at %s: %v", when, err)
		}
	}
	exact, err := Parse([]byte("from: 2026-12-01T09:00:00Z\nuntil: 2026-12-01T17:00:00Z\n"), zone)
	if err != nil {
		t.Fatal(err)
	}
	if exact.Open(at("2026-12-01T08:59:59Z")) == nil || exact.Open(at("2026-12-01T09:00:00Z")) != nil ||
		exact.Open(at("2026-12-01T17:00:00Z")) == nil || !strings.Contains(exact.Open(at("2026-12-02T00:00:00Z")).Error(),
		"the engagement is over") {
		t.Error("exact times")
	}
}

// A file that cannot be read as a scope is refused, with what is wrong.
func TestParseRefusals(t *testing.T) {
	for text, want := range map[string]string{
		"":                                    "names nothing",
		"name: Q1\n":                          "names nothing",
		"exclude:\n  - dev.owasp.org\n":       "name, from, until, in and out",
		"in: owasp.org\n":                     "name, from, until, in and out",
		"in:\n  - 64496\n":                    "is written AS64496",
		"in:\n  - AS\n":                       "not an autonomous system's number",
		"in:\n  - https://owasp.org/\n":       "a web address is not an entry",
		"in:\n  - owasp.org:8443\n":           "without a port or a path",
		"in:\n  - owasp.org/admin\n":          "without a port or a path",
		"in:\n  - 192.0.2.9-192.0.2.1\n":      "a range runs from an address to a later one",
		"in:\n  - 192.0.2.1-2001:db8::1\n":    "a range runs from an address to a later one",
		"in:\n  - 192.0.2.300\n":              "is not a name",
		"in:\n  - www.*.owasp.org\n":          "is not a name",
		"in:\n  - intranet\n":                 "is not a name",
		"out:\n  - \"\"\n":                    "out: an entry is empty",
		"in:\n  - fe80::1%eth0\n":             "is not an address or a network",
		"from: next week\n":                   "from: \"next week\" is not a date",
		"from: 2026-12-19\nuntil: 2026-12-01": "until is before from",
	} {
		if _, err := Parse([]byte(text), time.UTC); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", text, err)
		}
	}
	// one day is an engagement
	if _, err := Parse([]byte("from: 2026-12-01\nuntil: 2026-12-01\n"), time.UTC); err != nil {
		t.Errorf("a day: %v", err)
	}
}

// Read names the file in what it refuses.
func TestRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scope.yaml")
	if err := os.WriteFile(path, []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := Read(path); err != nil || s.Name != "Q1 external test" {
		t.Errorf("a scope file: %+v, %v", s, err)
	}
	if _, err := Read(filepath.Join(dir, "none.yaml")); err == nil || !strings.Contains(err.Error(), "the scope file") {
		t.Errorf("a file that is not there: %v", err)
	}
	if err := os.WriteFile(path, []byte("inn:\n  - owasp.org\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("a misspelled key: %v", err)
	}
	if err := os.WriteFile(path, []byte("in:\n  - "+strings.Repeat("a", maxFile)+".example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path); err == nil || !strings.Contains(err.Error(), "larger than a scope file") {
		t.Errorf("a file too large: %v", err)
	}
}

// The out list is given back kind by kind and in order, for a tool that
// keeps its own list of what not to touch.
func TestExcluded(t *testing.T) {
	s, err := Parse([]byte(sample), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	e := s.Excluded()
	if got := fmt.Sprint(e.Names, e.Under, e.Networks, e.Systems); got !=
		"[dev.owasp.org] [lab.owasp.org] [192.0.2.128/25] [64500]" {
		t.Errorf("the out list: %s", got)
	}
	var none *Scope
	if e := none.Excluded(); len(e.Names)+len(e.Under)+len(e.Networks)+len(e.Systems) != 0 {
		t.Errorf("no scope excludes %+v", e)
	}
}

// A range of addresses is the fewest networks that cover it, in an in
// or an out list, and an address is judged by them.
func TestRanges(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.10-192.0.2.20":     "192.0.2.10/31 192.0.2.12/30 192.0.2.16/30 192.0.2.20/32",
		"192.0.2.0 - 192.0.2.255":   "192.0.2.0/24",
		"198.51.100.7-198.51.100.7": "198.51.100.7/32",
		"0.0.0.0-255.255.255.255":   "0.0.0.0/0",
		"2001:db8::-2001:db8::ff":   "2001:db8::/120",
		"2001:db8::1-2001:db8::2":   "2001:db8::1/128 2001:db8::2/128",
	} {
		first, last, ok := addressRange(in)
		if !ok {
			t.Fatalf("%q is not read as a range", in)
		}
		var got []string
		for _, p := range rangeNetworks(first, last) {
			got = append(got, p.String())
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%q: %v, want %s", in, got, want)
		}
	}
	for _, not := range []string{"vpn-eu.acme.example", "192.0.2.1", "192.0.2.1-", "a-b", "192.0.2.0/24-192.0.2.255"} {
		if _, _, ok := addressRange(not); ok {
			t.Errorf("%q is read as a range", not)
		}
	}
	s, err := Parse([]byte("in:\n  - 192.0.2.10-192.0.2.20\nout:\n  - 192.0.2.15 - 192.0.2.16\n  - vpn-eu.acme.example\n"),
		time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	at := func(a string) Verdict { return s.Address(Address{Addr: netip.MustParseAddr(a)}) }
	if at("192.0.2.10") != In || at("192.0.2.20") != In || at("192.0.2.15") != Out || at("192.0.2.16") != Out ||
		at("192.0.2.9") != Unlisted || at("192.0.2.21") != Unlisted {
		t.Errorf("the verdicts: %v %v %v %v %v %v", at("192.0.2.10"), at("192.0.2.20"), at("192.0.2.15"),
			at("192.0.2.16"), at("192.0.2.9"), at("192.0.2.21"))
	}
	if s.Host("vpn-eu.acme.example", nil) != Out || len(s.Excluded().Networks) != 2 {
		t.Errorf("a name with a dash, and what is excluded: %v %v", s.Host("vpn-eu.acme.example", nil), s.Excluded())
	}
}
