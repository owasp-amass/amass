// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/inventory"
)

// The inventory of a domain lists its names with where they point, the
// services its hosts listen with and what is behind them, and its
// networks; an address it points at and does not hold is kept only to be
// matched, and no person is listed.
func TestFindInventory(t *testing.T) {
	g := graphtest.ServicesFixture()
	r, err := FindInventory(context.Background(), g, graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog},
		g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]inventory.Item{}
	for _, it := range r.Held.Items {
		by[string(it.Kind)+" "+it.Key] = it
		if it.Type == "Person" || it.Type == "ContactRecord" {
			t.Errorf("a person or a contact is listed: %+v", it)
		}
	}
	for _, want := range []string{"name owasp.org", "domain owasp.org", "name www.owasp.org", "name portal.owasp.org",
		"service www.owasp.org:tcp:443", "service portal.owasp.org:tcp:2222", "software nginx",
		"address 203.0.113.11", "network 203.0.113.0/24"} {
		if _, ok := by[want]; !ok {
			t.Errorf("no item %q among %d", want, len(by))
		}
	}
	if www := by["name www.owasp.org"]; strings.Join(www.Addresses, " ") != "151.101.1.1" || www.ID != "www.owasp.org" ||
		www.Type != "FQDN" {
		t.Errorf("www: %+v", www)
	}
	if cdn, ok := by["address 151.101.1.1"]; !ok || !cdn.Derived {
		t.Errorf("the address a name points at and the subject does not hold: %+v, %v", cdn, ok)
	}
	if own := by["address 203.0.113.11"]; own.Derived {
		t.Errorf("the subject's own address is marked as known only through a name: %+v", own)
	}
	if len(r.Held.Domains) == 0 || r.Held.Domains[0] != "owasp.org" || len(r.Held.Networks) == 0 ||
		len(r.Held.Owners) == 0 || r.Held.Owners[0] != "OWASP Foundation" {
		t.Errorf("domains %v, networks %v, owners %v", r.Held.Domains, r.Held.Networks, r.Held.Owners)
	}

	at := time.Date(2026, 12, 12, 6, 0, 0, 0, time.UTC)
	records := r.ExportAssets(at)
	names := 0
	for _, rec := range records {
		if rec.Schema != export.AssetSchema || rec.Time != "2026-12-12T06:00:00Z" || rec.Subject != "owasp.org" ||
			rec.Kind == "" || rec.Asset == "" || rec.AssetType == "" {
			t.Errorf("record %+v", rec)
		}
		if rec.Asset == "151.101.1.1" {
			t.Errorf("an address the subject does not hold is exported as its own: %+v", rec)
		}
		if rec.Kind == "name" {
			names++
		}
		// what is exported reads back as the same asset
		if key, ok := inventory.Key(inventory.Kind(rec.Kind), rec.Asset); !ok || by[rec.Kind+" "+key].ID != rec.AssetID {
			t.Errorf("%s %q does not read back", rec.Kind, rec.Asset)
		}
	}
	if names < 3 {
		t.Errorf("%d names exported", names)
	}
}

// The inventory says which autonomous system announces each address and
// network only when it is asked to: a network's by the announcement
// stored, an address's by the network that contains it, and so also for an
// address a name points at that the subject does not hold. The reads it
// costs are counted.
func TestInventoryOrigins(t *testing.T) {
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	plain, err := FindInventory(context.Background(), g, catalog, g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if plain.Origins != nil {
		t.Errorf("origins were read without being asked for: %v", plain.Origins)
	}
	r, err := FindInventory(WithOrigins(context.Background()), g, catalog, g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	for written, want := range map[string]string{"203.0.113.0/24": "64500", "203.0.113.11": "64500",
		"151.101.1.1": "54113"} {
		if got := r.Origins[written]; got != want {
			t.Errorf("%s is announced by %q, want %s (origins %v)", written, got, want, r.Origins)
		}
	}
	if r.Reads <= plain.Reads || len(r.Held.Items) != len(plain.Held.Items) {
		t.Errorf("%d reads with origins and %d without; %d items and %d", r.Reads, plain.Reads, len(r.Held.Items),
			len(plain.Held.Items))
	}
}
