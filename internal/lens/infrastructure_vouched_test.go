// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// vouchedInfraGraph holds one organization record, Acme Corporation, that
// four registrations name: its domain's (the record a session vouches
// for), a netblock's whose contact gives the same phone number, an
// autonomous system's whose contact has mail at the domain, and a
// namesake's netblock and autonomous system, which share the name alone.
func vouchedInfraGraph() graphtest.FakeGraph {
	g := graphtest.FakeGraph{Assets: map[string]graph.Asset{}}
	add := func(id, typ string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: content}
	}
	link := func(from, to, label string) {
		g.Links = append(g.Links, graph.Relation{ID: label + from + to, FromID: from, ToID: to, Label: label,
			Type: "SimpleRelation"})
	}
	add("acme", "Organization", map[string]any{"name": "Acme Corporation"})
	for _, cr := range []string{"cr-domain", "cr-net", "cr-as", "cr-namesake"} {
		add(cr, "ContactRecord", map[string]any{})
		link(cr, "acme", "organization")
	}
	add("dr", "DomainRecord", map[string]any{"domain": "acme.example"})
	link("dr", "cr-domain", "registrant_contact")
	add("phone", "Phone", map[string]any{"e164": "+13155550100"})
	link("cr-domain", "phone", "phone")

	add("ipr-own", "IPNetRecord", map[string]any{"cidr": "192.0.2.0/24"})
	link("ipr-own", "cr-net", "registrant_contact")
	link("cr-net", "phone", "phone")

	add("asr-own", "AutnumRecord", map[string]any{"number": "64500"})
	link("asr-own", "cr-as", "registrant_contact")
	add("noc", "Identifier", map[string]any{"id": "noc@corp.acme.example", "id_type": "email"})
	link("cr-as", "noc", "id")
	add("as-own", "AutonomousSystem", map[string]any{"number": "64500"})
	link("as-own", "asr-own", "registration")
	add("nb-own", "Netblock", map[string]any{"cidr": "203.0.113.0/24"})
	link("as-own", "nb-own", "announces")

	add("ipr-other", "IPNetRecord", map[string]any{"cidr": "198.51.100.0/24"})
	link("ipr-other", "cr-namesake", "registrant_contact")
	add("asr-other", "AutnumRecord", map[string]any{"number": "64510"})
	link("asr-other", "cr-namesake", "registrant_contact")
	add("other-phone", "Phone", map[string]any{"e164": "+442079460000"})
	link("cr-namesake", "other-phone", "phone")
	add("as-other", "AutonomousSystem", map[string]any{"number": "64510"})
	link("as-other", "asr-other", "registration")
	add("nb-other", "Netblock", map[string]any{"cidr": "198.18.0.0/24"})
	link("as-other", "nb-other", "announces")
	return g
}

// A registration that names the organization is its own only when a
// record in scope shares more than the name with it. A namesake's is
// listed on the name, for review, and nothing its autonomous system
// announces is counted. A caller that knows no scope counts them all.
func TestRegistryRecordsOfANamesake(t *testing.T) {
	g := vouchedInfraGraph()
	signals := func(r RelatedInfrastructureReport) map[string][]string {
		out := map[string][]string{}
		for _, a := range r.Assets {
			out[a.Asset] = a.SignalIDs
		}
		return out
	}

	r, err := FindRelatedInfrastructureVouched(context.Background(), g, "acme",
		func(id string) bool { return id == "cr-domain" })
	if err != nil {
		t.Fatal(err)
	}
	got := signals(r)
	for asset, want := range map[string]string{
		"192.0.2.0/24":    SigIPNetRegistrantOrg,  // the same phone number
		"64500":           SigASNRegistrantOrg,    // mail at the domain in scope
		"203.0.113.0/24":  SigSmallASNAnnounced,   // announced by the organization's AS
		"198.51.100.0/24": SigIPNetRegistrantName, // the name alone
		"64510":           SigASNRegistrantName,
	} {
		if !slices.Equal(got[asset], []string{want}) {
			t.Errorf("%s: signals %v, want %s", asset, got[asset], want)
		}
	}
	if ids, ok := got["198.18.0.0/24"]; ok {
		t.Errorf("a prefix a namesake's AS announces is counted: %v", ids)
	}
	expand, review := InfrastructureExpansion(r)
	for _, a := range expand {
		if a.Asset == "198.51.100.0/24" || a.Asset == "64510" {
			t.Errorf("a namesake's %s would be added to the scope", a.Asset)
		}
	}
	if !slices.ContainsFunc(review, func(a InfrastructureAsset) bool { return a.Asset == "198.51.100.0/24" }) {
		t.Errorf("the namesake's netblock is not left for review: %+v", review)
	}

	// without a scope, every record of the name counts, as before
	all, err := FindRelatedInfrastructure(context.Background(), g, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if got := signals(all); !slices.Equal(got["198.51.100.0/24"], []string{SigIPNetRegistrantOrg}) ||
		len(got["198.18.0.0/24"]) == 0 {
		t.Errorf("without a scope: %v", got)
	}
}
