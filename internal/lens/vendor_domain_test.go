// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// An outside domain with no organization stored is named by itself, not by
// its registration contact's mailbox, which may be its registrar's; and of
// the organizations its registration names, the registrant's names it, not
// an administrative contact's.
func TestOutsideDomainNaming(t *testing.T) {
	g := graphtest.FakeGraph{Assets: map[string]graph.Asset{}}
	add := func(id, typ string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: content}
	}
	link := func(from, label, to string) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to, Label: label,
			Type: "SimpleRelation"})
	}
	add("acme-cdn.com", "FQDN", map[string]any{"name": "acme-cdn.com"})
	add("dr-cdn", "DomainRecord", map[string]any{"domain": "acme-cdn.com"})
	add("cr-cdn", "ContactRecord", map[string]any{"discovered_at": "acme-cdn.com registrant_contact"})
	add("mail", "Identifier", map[string]any{"id": "admin@acme-registrar.com", "id_type": "email"})
	link("acme-cdn.com", "registration", "dr-cdn")
	link("dr-cdn", "registrant_contact", "cr-cdn")
	link("cr-cdn", "id", "mail")

	add("acme-widgets.com", "FQDN", map[string]any{"name": "acme-widgets.com"})
	add("dr-w", "DomainRecord", map[string]any{"domain": "acme-widgets.com"})
	add("cr-admin", "ContactRecord", map[string]any{"discovered_at": "acme-widgets.com admin_contact"})
	add("cr-reg", "ContactRecord", map[string]any{"discovered_at": "acme-widgets.com registrant_contact"})
	add("registrar", "Organization", map[string]any{"name": "Acme Brand Protection"})
	add("widgets", "Organization", map[string]any{"name": "Example Widgets"})
	link("acme-widgets.com", "registration", "dr-w")
	link("dr-w", "admin_contact", "cr-admin")
	link("dr-w", "registrant_contact", "cr-reg")
	link("cr-admin", "organization", "registrar")
	link("cr-reg", "organization", "widgets")

	d := dependencyScan{w: newOwnerTestWalker(g), owned: map[string]graph.Asset{}, ownDomains: map[string]bool{}}
	for start, want := range map[string]string{"acme-cdn.com": "acme-cdn.com", "acme-widgets.com": "Example Widgets"} {
		name, _, own, _, err := d.party(g.Assets[start])
		if err != nil {
			t.Fatal(err)
		}
		if name != want || own {
			t.Errorf("party of %s = %q (own %v), want %q", start, name, own, want)
		}
	}
	// the mailbox of a contact on a record of the subject's own still names
	// its party
	if name, _, _, _, err := d.party(g.Assets["cr-cdn"]); err != nil || name != "acme-registrar.com" {
		t.Errorf("party of the contact = %q (%v)", name, err)
	}
	// a contact at one of the subject's domains makes the domain its own
	d.ownDomains["acme-registrar.com"] = true
	if _, _, own, _, err := d.party(g.Assets["acme-cdn.com"]); err != nil || !own {
		t.Errorf("a domain the subject's own contact registered is not its own (%v)", err)
	}
}
