// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package bgptools

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oamnet "github.com/owasp-amass/open-asset-model/network"
)

// documentation prefix and AS number, answered by the test server
const (
	docPrefix = "203.0.113.0/24"
	docRecord = "64500 | 203.0.113.5 | 203.0.113.0/24 | ZZ | RIPE | 2010-07-14 | Example Networks"
)

func netblockEvent(t *testing.T, sess *plugintest.Session, cidr string) (*et.Event, *plugintest.Dispatcher) {
	t.Helper()
	nb := sess.Asset(t, &oamnet.Netblock{CIDR: netip.MustParsePrefix(cidr), Type: "IPv4"})
	d := &plugintest.Dispatcher{}
	return &et.Event{Name: cidr, Entity: nb, Session: sess, Dispatcher: d}, d
}

func newAutsys(bt *bgpTools) *autsys { return &autsys{name: bt.name + "-Netblock-Handler", plugin: bt} }

// A netblock's autonomous system is asked for once, stored as announcing
// it and sent on; within the TTL the stored answer is read instead.
func TestAutsysAsksForTheNetblocksAS(t *testing.T) {
	host, port, hits := whoisServer(t, map[string]string{docPrefix: docRecord})
	bt := newBGPTools(t, host, port)
	r := newAutsys(bt)
	sess := plugintest.NewSession(t)
	sess.TTL(60)

	e, d := netblockEvent(t, sess, docPrefix)
	if err := r.check(e); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(d.Names(), ","); got != "AS64500" {
		t.Errorf("dispatched %q", got)
	}
	if as := r.lookup(e, e.Entity, sess.StartTime().AddDate(0, 0, -1)); as == nil || as.Asset.Key() != "64500" {
		t.Errorf("the stored announcing AS = %v", as)
	}

	again, d2 := netblockEvent(t, sess, docPrefix)
	if err := r.check(again); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Errorf("bgp.tools was asked %d times, want once", hits.Load())
	}
	if got := strings.Join(d2.Names(), ","); got != "AS64500" {
		t.Errorf("the second check dispatched %q", got)
	}
}

// A netblock the session's ranges already hold with its AS is answered
// from them, without asking bgp.tools.
func TestAutsysReadsTheSessionsRanges(t *testing.T) {
	host, port, hits := whoisServer(t, map[string]string{"203.0.113.5": docRecord})
	bt := newBGPTools(t, host, port)
	sess := plugintest.NewSession(t)
	sess.TTL(60)

	// the address handler learns the netblock and its AS first
	ip := sess.Asset(t, &oamnet.IPAddress{Address: netip.MustParseAddr("203.0.113.5"), Type: "IPv4"})
	if err := bt.netblock.check(&et.Event{Entity: ip, Session: sess, Dispatcher: &plugintest.Dispatcher{}}); err != nil {
		t.Fatal(err)
	}
	asked := hits.Load()

	e, d := netblockEvent(t, sess, docPrefix)
	if err := newAutsys(bt).check(e); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != asked {
		t.Errorf("bgp.tools was asked %d more times for a netblock the ranges hold", hits.Load()-asked)
	}
	if got := strings.Join(d.Names(), ","); got != "AS64500" {
		t.Errorf("dispatched %q", got)
	}
}

// A reserved netblock is never sent to bgp.tools, and an answer that is
// not a record gives nothing.
func TestAutsysSendsNothingForAReservedNetblockAndKeepsNoBadAnswer(t *testing.T) {
	host, port, hits := whoisServer(t, map[string]string{docPrefix: "Error: no match"})
	r := newAutsys(newBGPTools(t, host, port))
	sess := plugintest.NewSession(t)
	sess.TTL(60)

	for _, cidr := range []string{"10.0.0.0/8", "192.168.0.0/16"} {
		e, d := netblockEvent(t, sess, cidr)
		if err := r.check(e); err != nil {
			t.Fatal(err)
		}
		if len(d.Events()) != 0 {
			t.Errorf("%s gave %v", cidr, d.Names())
		}
	}
	if hits.Load() != 0 {
		t.Errorf("bgp.tools was asked %d times about reserved netblocks", hits.Load())
	}

	e, d := netblockEvent(t, sess, docPrefix)
	if err := r.check(e); err != nil {
		t.Fatal(err)
	}
	if len(d.Events()) != 0 {
		t.Errorf("an answer that is not a record gave %v", d.Names())
	}
}
