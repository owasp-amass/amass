// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// netNameGraph answers value searches for the net_name_search property.
type netNameGraph struct {
	graphtest.FakeGraph
	searched map[string][]graph.Asset // pattern -> IPNetRecords
}

func (g netNameGraph) FindByTagValue(_ context.Context, assetType, name, value string, _ bool,
	_ int) ([]graph.Asset, bool, error) {
	if assetType != "IPNetRecord" || name != semantics.NetNameSearchProperty {
		return nil, false, nil
	}
	return g.searched[value], false, nil
}

func (netNameGraph) FindByAttribute(context.Context, string, string, string, bool, int) ([]graph.Asset, bool,
	error) {
	return nil, false, nil
}

// The organization's name resolves into a network whose net name carries its
// domain's label; that network, and the one a registry search found named
// like it, are named for it. A network named for someone else, and one the
// search found that does not carry the label, are not.
func netNameFixture() netNameGraph {
	g := graphtest.FakeGraph{Assets: map[string]graph.Asset{}, EvidenceByID: map[string][]graph.Evidence{}}
	asset := func(id, typ string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: content}
	}
	link := func(from, to, label string) {
		g.Links = append(g.Links, graph.Relation{ID: label + from + to, FromID: from, ToID: to,
			Label: label, Type: "SimpleRelation"})
	}
	asset("acme", "Organization", map[string]any{"name": "Acme Corporation"})
	asset("cr1", "ContactRecord", map[string]any{})
	asset("dr1", "DomainRecord", map[string]any{"domain": "acme.com"})
	asset("acme.com", "FQDN", map[string]any{"name": "acme.com"})
	asset("www.acme.com", "FQDN", map[string]any{"name": "www.acme.com"})
	asset("ip1", "IPAddress", map[string]any{"address": "192.0.2.10"})
	asset("ip2", "IPAddress", map[string]any{"address": "203.0.113.10"})
	link("cr1", "acme", "organization")
	link("dr1", "cr1", "registrant_contact")
	link("acme.com", "dr1", "registration")
	link("acme.com", "www.acme.com", "node")
	link("www.acme.com", "ip1", "dns_record")
	link("www.acme.com", "ip2", "dns_record")

	network := func(nb, cidr, rec, name string) {
		asset(nb, "Netblock", map[string]any{"cidr": cidr})
		asset(rec, "IPNetRecord", map[string]any{"cidr": cidr, "name": name})
		link(nb, rec, "registration")
	}
	network("nb1", "192.0.2.0/24", "rec1", "EXISP-ACME-01")
	link("nb1", "ip1", "contains")
	network("nb2", "198.51.100.0/24", "rec2", "EXISP-ACME-02")
	network("nb3", "198.51.100.128/25", "rec3", "EXISP-ACMEWIDGETS-03")
	network("nb4", "203.0.113.0/24", "rec4", "EXISP-WIDGETS-01")
	link("nb4", "ip2", "contains")

	g.EvidenceByID["rec1"] = []graph.Evidence{{ID: "p1", SubjectID: "rec1", Kind: "property",
		Property: map[string]any{"property_name": semantics.NetNameSearchProperty, "property_value": "EXISP-ACME-*"}}}
	return netNameGraph{FakeGraph: g, searched: map[string][]graph.Asset{
		"EXISP-ACME-*": {g.Assets["rec1"], g.Assets["rec2"], g.Assets["rec3"]}}}
}

func TestNetNameNetworks(t *testing.T) {
	g := netNameFixture()
	r, err := FindRelatedInfrastructure(context.Background(), g, "acme")
	if err != nil {
		t.Fatal(err)
	}

	got := map[string]InfrastructureAsset{}
	for _, a := range r.Assets {
		got[a.Asset] = a
	}
	for _, cidr := range []string{"192.0.2.0/24", "198.51.100.0/24"} {
		a, ok := got[cidr]
		if !ok || a.Confidence != InfrastructureConfidence(SigIPNetNameOwnDomain) || len(a.Witness) < 3 {
			t.Errorf("%s: %+v", cidr, a)
		}
	}
	for _, cidr := range []string{"198.51.100.128/25", "203.0.113.0/24"} {
		if _, ok := got[cidr]; ok {
			t.Errorf("%s is not named for the organization: %+v", cidr, got[cidr])
		}
	}

	// without value searches only the network the organization's name
	// resolves into is found
	r, err = FindRelatedInfrastructure(context.Background(), g.FakeGraph, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Assets) != 1 || r.Assets[0].Asset != "192.0.2.0/24" {
		t.Errorf("without value searches: %+v", r.Assets)
	}
}
