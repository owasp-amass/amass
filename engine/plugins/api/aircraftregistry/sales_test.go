// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package aircraftregistry

import (
	"log/slog"
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v6/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/amass/v6/internal/graph"
	dbt "github.com/owasp-amass/asset-db/types"
)

// An aircraft the registry no longer lists for the organization is stored as
// formerly its own and not dispatched, and one it buys back is its own again.
func TestSoldAndBoughtBack(t *testing.T) {
	both := registryZip(t, row{reg: "0AC1", name: "ACME WIDGETS INC"}, row{reg: "0AC2", name: "ACME WIDGETS INC"})
	srv := &faa{data: both}
	first := registrySession(t, srv)
	acme := ownOrg(t, first, "Acme Widgets")
	look(t, newRegistry(t.TempDir()), first, acme)

	srv.data = registryZip(t, row{reg: "0AC1", name: "ACME WIDGETS INC"}, row{reg: "0AC2", name: "EXAMPLE HOLDINGS INC"})
	p := newRegistry(t.TempDir())
	if got := look(t, p, laterSession(t, first, srv, acme, true), acme); !slices.Equal(got,
		[]string{"aircraft_registration:N0AC1"}) {
		t.Errorf("after the sale: dispatched %v, want N0AC1", got)
	}
	want := graph.AircraftInfo{Registration: "N0AC2", Registrant: "Acme Widgets", Former: true, Source: p.source.Name}
	if got := record(t, first, "N0AC2"); got != want {
		t.Errorf("the aircraft that was sold: %+v, want %+v", got, want)
	}

	// what is stored again is what was stored first, which has to be the last record
	srv.data = both
	if got := look(t, newRegistry(t.TempDir()), laterSession(t, first, srv, acme, true), acme); len(got) != 2 {
		t.Errorf("after it was bought back: dispatched %v", got)
	}
	if got := record(t, first, "N0AC2"); got.Former || got.Registrant != "Acme Widgets" {
		t.Errorf("the aircraft that was bought back: %+v", got)
	}
}

// An aircraft one organization of the footprint sold to another is the
// buyer's, whichever of them is looked up first.
func TestSoldWithinTheFootprint(t *testing.T) {
	for _, sellerFirst := range []bool{true, false} {
		srv := &faa{data: registryZip(t, row{name: "ACME WIDGETS INC"})}
		first := registrySession(t, srv)
		seller, buyer := ownOrg(t, first, "Acme Widgets"), ownOrg(t, first, "Example Holdings")
		look(t, newRegistry(t.TempDir()), first, seller)

		srv.data = registryZip(t, row{name: "EXAMPLE HOLDINGS INC"})
		p := newRegistry(t.TempDir())
		later := laterSession(t, first, srv, seller, true)
		later.Scope().Add(buyer.Asset)
		order := []*dbt.Entity{seller, buyer}
		if !sellerFirst {
			slices.Reverse(order)
		}
		for _, o := range order {
			look(t, p, later, o)
		}
		if got := record(t, first, "N0AC1"); got.Former || got.Registrant != "Example Holdings" {
			t.Errorf("seller first = %v: the last record is %+v", sellerFirst, got)
		}
		if !marked(p, later, seller) || !marked(p, later, buyer) {
			t.Errorf("seller first = %v: an organization was not marked", sellerFirst)
		}
	}
}

// The buyer's record can come between the seller's aircraft being read and its
// sale being stored, when both are looked up at once: it stays the last.
func TestSoldWhileTheBuyerIsStored(t *testing.T) {
	srv := &faa{data: registryZip(t, row{name: "ACME WIDGETS INC"})}
	sess := registrySession(t, srv)
	seller, buyer := ownOrg(t, sess, "Acme Widgets"), ownOrg(t, sess, "Example Holdings")
	p := newRegistry(t.TempDir())
	look(t, p, sess, seller)

	e := &et.Event{Entity: seller, Session: sess, Dispatcher: &plugintest.Dispatcher{}}
	held, _ := p.held(e, seller, slog.Attr{})
	if len(held) != 1 {
		t.Fatalf("the seller holds %+v", held)
	}
	srv.data = registryZip(t, row{name: "EXAMPLE HOLDINGS INC"})
	look(t, newRegistry(t.TempDir()), sess, buyer)
	if !p.sold(e, seller, held[0], slog.Attr{}) {
		t.Error("the sale is reported as not stored")
	}
	if got := record(t, sess, "N0AC1"); got.Former || got.Registrant != "Example Holdings" {
		t.Errorf("the last record is %+v", got)
	}
}
