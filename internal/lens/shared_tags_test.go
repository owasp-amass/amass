// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

func TestInstitutions(t *testing.T) {
	for want, names := range map[int][]string{
		0: nil,
		1: {"Acme College", "Acme University", "ACME COLLEGE INC."},
		2: {"Acme College", "Zenith University"},
		3: {"Acme College", "Zenith University", "Orbit Athletic Conference"},
	} {
		if got := institutions(names); got != want {
			t.Errorf("institutions(%q) = %d, want %d", names, got, want)
		}
	}
	// a name that joins two groups makes them one
	if got := institutions([]string{"Acme College", "Zenith University", "Acme Zenith Partnership"}); got != 1 {
		t.Errorf("joined groups = %d, want 1", got)
	}
	// generic words alone name no one
	if got := institutions([]string{"University", "Acme College"}); got != 1 {
		t.Errorf("a generic name counted: %d", got)
	}
}

// sharedTagGraph has a tag on the sites of two schools: acme-athletics.example,
// registered to Acme College, and zenith-athletics.example, whose
// registrant is as given.
func sharedTagGraph(zenithRegistrant string) graphtest.PlannedGraph {
	g := graphtest.PlannedGraph{FakeGraph: graphtest.FakeGraph{Assets: map[string]graph.Asset{}}}
	link := func(from, label, to string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: "SimpleRelation"})
	}
	for domain, owner := range map[string]string{"acme-athletics.example": "Acme College",
		"zenith-athletics.example": zenithRegistrant} {
		g.Assets[domain] = graph.Asset{ID: domain, Type: "FQDN", Key: domain, Content: map[string]any{"name": domain}}
		g.Assets["dr-"+domain] = graph.Asset{ID: "dr-" + domain, Type: "DomainRecord", Key: domain}
		g.Assets["cr-"+domain] = graph.Asset{ID: "cr-" + domain, Type: "ContactRecord", Key: domain}
		g.Assets["o-"+domain] = graph.Asset{ID: "o-" + domain, Type: "Organization", Key: owner,
			Content: map[string]any{"name": owner}}
		link(domain, "registration", "dr-"+domain)
		link("dr-"+domain, "registrant_contact", "cr-"+domain)
		link("cr-"+domain, "organization", "o-"+domain)
	}
	return g
}

func TestSharedTag(t *testing.T) {
	apexes := map[string]bool{"acme-athletics.example": true, "zenith-athletics.example": true}
	ctx := context.Background()
	if !sharedTag(ctx, sharedTagGraph("Zenith University"), apexes) {
		t.Error("a tag on two schools' sites is not shared")
	}
	if sharedTag(ctx, sharedTagGraph("Acme University"), apexes) {
		t.Error("a tag on two records of one institution is taken for shared")
	}

	// the organizations a domain was admitted for count as its owners too
	owners := WithDomainOwners(ctx, func(domain string) []string {
		if domain == "zenith-athletics.example" {
			return []string{"Zenith University"}
		}
		return nil
	})
	if !sharedTag(owners, sharedTagGraph("Domains By Proxy, LLC"), apexes) {
		t.Error("a domain admitted for another organization does not make the tag shared")
	}
}

// The organization's own site counts among a tag's carriers: one other site
// carrying its tag, registered to an unrelated institution, is not tied by
// it; one registered to the same institution is.
func TestOwnSiteCountsAmongTagCarriers(t *testing.T) {
	for zenith, tied := range map[string]bool{"Zenith University": false, "Acme University": true} {
		g := sharedTagGraph(zenith)
		link := func(from, label, to string) {
			g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
				Label: label, Type: "SimpleRelation"})
		}
		g.Assets["tag"] = graph.Asset{ID: "tag", Type: "Identifier", Key: "favicon_mmh3:12345",
			Content: map[string]any{"id_type": "favicon_mmh3", "id": "12345"}}
		g.Assets["own"] = graph.Asset{ID: "own", Type: "Service", Key: "own"}
		link("acme-athletics.example", "port", "own")
		link("own", "fingerprint", "tag")
		g.Assets["u-z"] = graph.Asset{ID: "u-z", Type: "URL", Key: "https://zenith-athletics.example/",
			Content: map[string]any{"url": "https://zenith-athletics.example/"}}
		link("u-z", "domain", "zenith-athletics.example")
		link("u-z", "fingerprint", "tag")

		got := map[string]bool{}
		hub := hubCheck{rule: graph.HubRule{Limit: 25}, skips: &hubSkips{}}
		fingerprintSiblings(context.Background(), g, "own", "tag", SigSharedFavicon, "shared favicon",
			graph.WitnessEdge{}, hub, nil, func(apex, _, _ string, _ ...graph.WitnessEdge) { got[apex] = true })
		if got["zenith-athletics.example"] != tied {
			t.Errorf("registrant %s: tied %v, want %v", zenith, got, tied)
		}
	}
}
