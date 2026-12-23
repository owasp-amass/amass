// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package targets

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export/engagement"
	"github.com/owasp-amass/amass/v5/internal/inventory"
)

var seen = time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

// item makes an item as the inventory lens does: by the key of its kind.
func item(t *testing.T, kind inventory.Kind, label string, addresses ...string) inventory.Item {
	t.Helper()
	key, ok := inventory.Key(kind, label)
	if !ok {
		t.Fatalf("%s %q has no key", kind, label)
	}
	return inventory.Item{Kind: kind, Key: key, Label: label, Addresses: addresses, LastSeen: seen}
}

func held(t *testing.T) inventory.Held {
	t.Helper()
	provider := item(t, inventory.Address, "203.0.113.9")
	provider.Derived = true
	old := item(t, inventory.Service, "www.owasp.org:8080")
	old.LastSeen = seen.AddDate(0, -3, 0)
	return inventory.Held{Items: []inventory.Item{
		item(t, inventory.Name, "www.owasp.org", "203.0.113.9"),
		item(t, inventory.Name, "owasp.org", "192.0.2.10"),
		item(t, inventory.Name, "dev.owasp.org", "192.0.2.20"),
		item(t, inventory.Name, "app.owasp.org", "192.0.2.130"),
		item(t, inventory.Name, "WWW.OWASP.ORG"),
		item(t, inventory.Address, "192.0.2.10"),
		item(t, inventory.Address, "192.0.2.9"),
		item(t, inventory.Address, "192.0.2.130"),
		item(t, inventory.Address, "2001:db8::1"),
		provider,
		item(t, inventory.Network, "192.0.2.0/25"),
		item(t, inventory.Network, "192.0.2.128/25"),
		item(t, inventory.Network, "198.51.100.0/24"),
		item(t, inventory.URL, "https://www.owasp.org/login"),
		item(t, inventory.URL, "https://dev.owasp.org/"),
		item(t, inventory.URL, "http://192.0.2.10:8080/admin"),
		item(t, inventory.Service, "www.owasp.org:443"),
		item(t, inventory.Service, "www.owasp.org:22"),
		item(t, inventory.Service, "dev.owasp.org:443"),
		item(t, inventory.Service, "192.0.2.10:443"),
		item(t, inventory.Service, "192.0.2.9:3389"),
		item(t, inventory.Service, "[2001:db8::1]:443"),
		item(t, inventory.Service, "192.0.2.10:udp:53"),
		old,
		// never a target: who an asset belongs to, and what could name a person
		item(t, inventory.Organization, "OWASP Foundation"),
		item(t, inventory.Account, "123456789012"),
		item(t, inventory.Domain, "owasp.org"),
	}}
}

func scope(t *testing.T) *engagement.Scope {
	t.Helper()
	s, err := engagement.Parse([]byte("name: Q1 external test\nin:\n  - owasp.org\n  - \"*.owasp.org\"\n"+
		"  - 192.0.2.0/24\n  - AS64496\nout:\n  - dev.owasp.org\n  - 192.0.2.128/25\n"), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func build(t *testing.T, opt Options) List {
	t.Helper()
	l, err := Build(held(t), opt)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// left writes what a list left out, as "reason=count; reason=count".
func left(l List) string {
	var out []string
	for _, x := range l.Left {
		out = append(out, fmt.Sprintf("%s=%d", x.Reason, x.Count))
	}
	return strings.Join(out, "; ")
}

// With no scope a list holds everything of the kinds asked for, each
// once and in order: names by default, and an address a name points at
// that the subject does not hold unless only its own are asked for.
func TestBuildWithoutScope(t *testing.T) {
	l := build(t, Options{})
	want := []string{"app.owasp.org", "dev.owasp.org", "owasp.org", "www.owasp.org"}
	if !reflect.DeepEqual(l.Lines, want) || l.Count[Names] != 4 || len(l.Left) != 0 {
		t.Errorf("names: %v, left %v", l.Lines, l.Left)
	}

	l = build(t, Options{Include: "addresses"})
	want = []string{"192.0.2.9", "192.0.2.10", "192.0.2.130", "203.0.113.9", "2001:db8::1"}
	if !reflect.DeepEqual(l.Lines, want) || len(l.Left) != 0 || l.Provider != 1 {
		t.Errorf("addresses: %v, left %v, provider's %d", l.Lines, l.Left, l.Provider)
	}
	l = build(t, Options{Include: "addresses", Own: true})
	want = []string{"192.0.2.9", "192.0.2.10", "192.0.2.130", "2001:db8::1"}
	if !reflect.DeepEqual(l.Lines, want) || left(l) != "not the subject's own=1" || l.Provider != 0 {
		t.Errorf("its own addresses: %v, left %s", l.Lines, left(l))
	}

	l = build(t, Options{Include: " Networks, urls ,networks"})
	want = []string{"192.0.2.0/25", "192.0.2.128/25", "198.51.100.0/24", "http://192.0.2.10:8080/admin",
		"https://dev.owasp.org/", "https://www.owasp.org/login"}
	if !reflect.DeepEqual(l.Lines, want) || !reflect.DeepEqual(l.Kinds, []string{Networks, URLs}) ||
		l.Count[Networks] != 3 || l.Count[URLs] != 3 {
		t.Errorf("networks and web addresses: %v %v %v", l.Lines, l.Kinds, l.Count)
	}

	// services: TCP only, a name's before an address's, ports as numbers
	l = build(t, Options{Include: "services", Since: seen.AddDate(0, 0, -30)})
	want = []string{"dev.owasp.org:443", "www.owasp.org:22", "www.owasp.org:443", "192.0.2.9:3389", "192.0.2.10:443",
		"[2001:db8::1]:443"}
	if !reflect.DeepEqual(l.Lines, want) || left(l) != "not seen since 2026-11-10=1; not TCP=1" {
		t.Errorf("services: %v, left %s", l.Lines, left(l))
	}
	if l = build(t, Options{Include: "services"}); len(l.Lines) != 7 || left(l) != "not TCP=1" {
		t.Errorf("services of any age: %v, left %s", l.Lines, left(l))
	}

	var written bytes.Buffer
	if err := build(t, Options{}).Write(&written); err != nil ||
		written.String() != "app.owasp.org\ndev.owasp.org\nowasp.org\nwww.owasp.org\n" {
		t.Errorf("written: %q, %v", written.String(), err)
	}
	if _, err := Build(held(t), Options{Include: "names,people"}); err == nil ||
		!strings.Contains(err.Error(), "a target list holds names, addresses, networks, urls, services") {
		t.Errorf("a kind a list does not hold: %v", err)
	}
	if !reflect.DeepEqual(Kinds(), []string{Names, Addresses, Networks, URLs, Services}) {
		t.Errorf("the kinds: %v", Kinds())
	}
}

// With a scope a list holds only what the scope allows, and counts what
// it left out by why: a name an out entry names or that points at an out
// address, an address no in entry covers, a network any part of which is
// out, and a web address or a service on a host that is not in.
func TestBuildWithScope(t *testing.T) {
	s := scope(t)
	l := build(t, Options{Scope: s})
	// dev is named out; app points at an address that is out
	if !reflect.DeepEqual(l.Lines, []string{"owasp.org", "www.owasp.org"}) || left(l) != "out of scope=2" {
		t.Errorf("names: %v, left %s", l.Lines, left(l))
	}

	l = build(t, Options{Scope: s, Include: "addresses"})
	if !reflect.DeepEqual(l.Lines, []string{"192.0.2.9", "192.0.2.10"}) ||
		left(l) != "out of scope=1; not in the scope file=2" {
		t.Errorf("addresses: %v, left %s", l.Lines, left(l))
	}
	// the provider's address is in once the system that announces it is
	l = build(t, Options{Scope: s, Include: "addresses", Origins: map[string]string{"203.0.113.9": "64496"}})
	if !reflect.DeepEqual(l.Lines, []string{"192.0.2.9", "192.0.2.10", "203.0.113.9"}) {
		t.Errorf("addresses by the system that announces them: %v", l.Lines)
	}
	// and left out with the rest when only the subject's own are asked for
	l = build(t, Options{Scope: s, Include: "addresses", Own: true})
	if !reflect.DeepEqual(l.Lines, []string{"192.0.2.9", "192.0.2.10"}) ||
		left(l) != "out of scope=1; not in the scope file=1; not the subject's own=1" {
		t.Errorf("its own addresses: %v, left %s", l.Lines, left(l))
	}

	l = build(t, Options{Scope: s, Include: "networks", Origins: map[string]string{"198.51.100.0/24": "64496"}})
	if !reflect.DeepEqual(l.Lines, []string{"192.0.2.0/25", "198.51.100.0/24"}) || left(l) != "out of scope=1" {
		t.Errorf("networks: %v, left %s", l.Lines, left(l))
	}

	l = build(t, Options{Scope: s, Include: "urls,services"})
	want := []string{"http://192.0.2.10:8080/admin", "https://www.owasp.org/login", "www.owasp.org:22",
		"www.owasp.org:443", "www.owasp.org:8080", "192.0.2.9:3389", "192.0.2.10:443"}
	if !reflect.DeepEqual(l.Lines, want) || left(l) != "out of scope=2; not in the scope file=1; not TCP=1" {
		t.Errorf("web addresses and services: %v, left %s", l.Lines, left(l))
	}
}

// The services of a list are given as endpoints too, each with the
// addresses it can be listed under: the host itself, or the addresses
// its name points at that the list allows.
func TestEndpoints(t *testing.T) {
	at := func(l List, line string) string {
		for _, e := range l.Endpoints {
			if e.Host+":"+fmt.Sprint(e.Port) == line {
				return fmt.Sprint(e.Addresses)
			}
		}
		return "none"
	}
	l := build(t, Options{Include: "names,services"})
	if len(l.Endpoints) != l.Count[Services] || at(l, "www.owasp.org:443") != "[203.0.113.9]" ||
		at(l, "dev.owasp.org:443") != "[192.0.2.20]" || at(l, "192.0.2.9:3389") != "[192.0.2.9]" ||
		at(l, "2001:db8::1:443") != "[2001:db8::1]" {
		t.Errorf("endpoints: %+v", l.Endpoints)
	}
	for _, e := range l.Endpoints {
		if e.LastSeen.IsZero() {
			t.Errorf("an endpoint with no time: %+v", e)
		}
	}
	if l = build(t, Options{}); len(l.Endpoints) != 0 {
		t.Errorf("a list of names has endpoints: %+v", l.Endpoints)
	}
	// a provider's address is not one the subject's own services are
	// listed under, and neither is one the scope does not cover
	// a service listed under a provider's address counts it, once
	if l = build(t, Options{Include: "services"}); l.Provider != 1 {
		t.Errorf("services under the provider's address: %d", l.Provider)
	}
	l = build(t, Options{Include: "services", Own: true})
	if at(l, "www.owasp.org:443") != "[]" || at(l, "192.0.2.10:443") != "[192.0.2.10]" || l.Provider != 0 {
		t.Errorf("its own: %+v", l.Endpoints)
	}
	l = build(t, Options{Include: "services", Scope: scope(t)})
	if at(l, "www.owasp.org:443") != "[]" || at(l, "dev.owasp.org:443") != "none" {
		t.Errorf("in scope: %+v", l.Endpoints)
	}
	l = build(t, Options{Include: "services", Scope: scope(t), Origins: map[string]string{"203.0.113.9": "64496"}})
	if at(l, "www.owasp.org:443") != "[203.0.113.9]" {
		t.Errorf("in scope by the system that announces it: %+v", l.Endpoints)
	}
}

// A judge gives the scope's verdict on a host as a list does: a name by
// the entries that name it and by where it points, an address by the
// entries that cover it.
func TestJudge(t *testing.T) {
	j := NewJudge(held(t), Options{Scope: scope(t), Origins: map[string]string{"203.0.113.9": "64496"}})
	for host, want := range map[string]engagement.Verdict{
		"www.owasp.org":  engagement.In,
		"WWW.OWASP.ORG":  engagement.In,
		"dev.owasp.org":  engagement.Out,
		"app.owasp.org":  engagement.Out,
		"utica.edu":      engagement.Unlisted,
		"192.0.2.10":     engagement.In,
		"192.0.2.130":    engagement.Out,
		"203.0.113.9":    engagement.In,
		"[2001:db8::1]":  engagement.Unlisted,
		" 198.51.100.7 ": engagement.Unlisted,
	} {
		if got := j.Host(host); got != want {
			t.Errorf("%q: %d, want %d", host, got, want)
		}
	}
	if NewJudge(held(t), Options{}).Host("utica.edu") != engagement.In {
		t.Error("no scope refused a host")
	}
}

// The addresses no name points at are counted, so a list can say where they
// come from; a provider's are not among them.
func TestUnnamedAddresses(t *testing.T) {
	l, err := Build(held(t), Options{Include: Addresses})
	if err != nil {
		t.Fatal(err)
	}
	if l.Unnamed != 2 || l.Provider != 1 || l.Count[Addresses] != 5 {
		t.Errorf("%d unnamed and %d of a provider among %d addresses", l.Unnamed, l.Provider, l.Count[Addresses])
	}
}
