// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"strings"
	"testing"

	oam "github.com/owasp-amass/open-asset-model"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/inventory"
)

// Every bug-bounty program has its page on its platform's host, so a page
// says nothing of who controls the host.
func TestBountyPlatformsAreSharedHosts(t *testing.T) {
	for host, want := range map[string]bool{"hackerone.com": true, "www.bugcrowd.com": true, "owasp.org": false} {
		if got := SharedPlatformHost(host); got != want {
			t.Errorf("SharedPlatformHost(%s) = %v, want %v", host, got, want)
		}
	}
}

// An organization's bug-bounty program gives it the program's page and not
// the platform.
func TestProgramPageDoesNotGiveThePlatform(t *testing.T) {
	g := graphtest.VendorFixture()
	page := "https://hackerone.com/owasp"
	g.Assets["program"] = graph.Asset{ID: "program", Type: "Account", Key: "hackerone:owasp",
		Content: map[string]any{"unique_id": "hackerone:owasp", "account_type": "bug_bounty_program"}}
	g.Assets[page] = graph.Asset{ID: page, Type: "URL", Key: page, Content: map[string]any{"url": page}}
	g.Assets["hackerone.com"] = graph.Asset{ID: "hackerone.com", Type: "FQDN", Key: "hackerone.com",
		Content: map[string]any{"name": "hackerone.com"}}
	for _, l := range [][3]string{{"owasp", "account", "program"}, {"program", "profile_page", page},
		{page, "domain", "hackerone.com"}} {
		g.Links = append(g.Links, graph.Relation{ID: l[0] + l[1], FromID: l[0], ToID: l[2], Label: l[1],
			Type: "SimpleRelation"})
	}

	s, err := newScope(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{}, LensCoverage)
	if err != nil {
		t.Fatal(err)
	}
	if _, own := s.owned[page]; !own {
		t.Error("the program's page is not in the footprint")
	}
	if _, own := s.owned["hackerone.com"]; own {
		t.Error("the bug-bounty platform is in the footprint")
	}
}

// A lookalike names the party its domain registration does.
func TestLookalikeNamesItsRegistrant(t *testing.T) {
	g := graphtest.VendorFixture()
	add := func(id, typ string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: content}
	}
	add("owsp.org", "FQDN", map[string]any{"name": "owsp.org"})
	add("rec-owsp", "DomainRecord", map[string]any{"domain": "owsp.org"})
	add("cr-owsp", "ContactRecord", nil)
	add("org-owsp", "Organization", map[string]any{"name": "Acme Parking"})
	for _, l := range [][3]string{{"owsp.org", "registration", "rec-owsp"},
		{"rec-owsp", "registrant_contact", "cr-owsp"}, {"cr-owsp", "organization", "org-owsp"}} {
		g.Links = append(g.Links, graph.Relation{ID: l[0] + l[1], FromID: l[0], ToID: l[2], Label: l[1],
			Type: "SimpleRelation"})
	}

	r, err := FindLookalikes(context.Background(), g, postureCatalog(), g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range r.Lookalikes {
		if l.Domain == "owsp.org" {
			if l.Registrant != "Acme Parking" {
				t.Errorf("registrant = %q, want Acme Parking", l.Registrant)
			}
			return
		}
	}
	t.Errorf("owsp.org is not among %+v", r.Lookalikes)
}

// Only the cloud resources that are buckets are listed as buckets.
func TestInventoryListsBucketsAmongCloudResources(t *testing.T) {
	c := &inventoryCollector{held: &inventory.Held{}, seen: map[string]int{}}
	for service, name := range map[string]string{"s3": "acme-files", "lambda": "acme-function"} {
		c.asset(graph.Asset{ID: name, Type: "CloudResource", Key: service + ":" + name,
			Content: map[string]any{"unique_id": service + ":" + name, "name": name, "service": service}}, false)
	}
	if len(c.held.Items) != 1 || c.held.Items[0].Kind != inventory.Bucket || c.held.Items[0].Label != "acme-files" {
		t.Errorf("items = %+v", c.held.Items)
	}
}

// The steps to a hosting party's location are relations of the model.
func TestGeographyPathsNameRelationsOfTheModel(t *testing.T) {
	labels := map[string]bool{}
	for _, m := range oam.RelationshipMeanings() {
		labels[m.Label] = true
	}
	for _, path := range loadGeographyRules().PartyLocationPaths {
		for _, step := range path {
			if _, label, _ := strings.Cut(step, " "); !labels[label] {
				t.Errorf("geography.json: the model has no relation %q", label)
			}
		}
	}
}
