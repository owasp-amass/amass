// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"reflect"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// A registration contact's mailbox names a party only when it is the
// registrant's: not a relay the registry or registrar answers from, not one
// that reads as a redaction or names the domain it is for.
func TestPartyEmailDomainsSkipRelays(t *testing.T) {
	g := graphtest.FakeGraph{Assets: map[string]graph.Asset{}}
	add := func(id, typ string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: content}
	}
	link := func(from, label, to string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to, Label: label,
			Type: "SimpleRelation"})
	}
	email := func(id, addr string) {
		add(id, "Identifier", map[string]any{"id": addr, "id_type": "email"})
	}

	add("rec", "DomainRecord", map[string]any{"domain": "acme-widgets.example"})
	add("rdap", "URL", map[string]any{"url": "https://rdap.registrar-a.example/domain/acme-widgets.example",
		"host": "rdap.registrar-a.example"})
	add("cr", "ContactRecord", map[string]any{"discovered_at": "acme-widgets.example registrant_contact"})
	add("reg-cr", "ContactRecord", map[string]any{"discovered_at": "acme-widgets.example registrar_contact"})
	link("rec", "rdap_url", "rdap")
	link("rec", "registrant_contact", "cr")
	link("rec", "registrar_contact", "reg-cr")
	email("e-reg", "support@help.registrar-b.example")
	link("reg-cr", "id", "e-reg")
	for id, addr := range map[string]string{
		"e1": "0123abcd-99@contact.registrar-a.example", // the registry server's domain
		"e2": "domains@registrar-b.example",             // the registrar contact's domain
		"e3": "redacted@registry.example",               // a redaction
		"e4": "acme-widgets.example-registrant@relay.example",
		"e5": "hostmaster@acme.example", // the registrant's own
	} {
		email(id, addr)
		link("cr", "id", id)
	}

	w := newOwnerTestWalker(g)
	got, err := w.partyEmailDomains(g.Assets["cr"], g.Assets["rec"])
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []string{"acme.example"}) {
		t.Errorf("party mail domains = %v, want only the registrant's own", got)
	}

	// the contact's registration is the record before it on the way there
	if r := registrationOf([]graph.Asset{g.Assets["rec"], g.Assets["cr"]}, g.Assets["cr"]); r.ID != "rec" {
		t.Errorf("registration of the contact = %q", r.ID)
	}
}

// A domain the vendor name catalog groups names its party before the
// mailbox of its registration's contact does.
func TestGroupedVendorWins(t *testing.T) {
	visited := []graph.Asset{{ID: "ns", Type: "FQDN", Key: "ns-1.awsdns-01.com"},
		{ID: "dr", Type: "DomainRecord", Content: map[string]any{"domain": "awsdns-01.com"}}}
	if got := groupedVendor(visited); got != "Amazon Route 53" {
		t.Errorf("grouped vendor = %q", got)
	}
	if got := groupedVendor([]graph.Asset{{ID: "x", Type: "FQDN", Key: "www.acme.example"}}); got != "" {
		t.Errorf("an ungrouped domain gave %q", got)
	}
}
