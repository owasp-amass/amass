// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package org

import (
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	dbt "github.com/owasp-amass/asset-db/types"
	oamcon "github.com/owasp-amass/open-asset-model/contact"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
)

func rel(name string) *oamgen.SimpleRelation { return &oamgen.SimpleRelation{Name: name} }

func createdOrg(t *testing.T, sess *plugintest.Session, name string) *dbt.Entity {
	t.Helper()
	ent, err := CreateOrgAsset(sess, nil, nil, &oamorg.Organization{Name: name}, srcA)
	if err != nil || ent == nil {
		t.Fatalf("%s was not created: %v", name, err)
	}
	return ent
}

// An organization's parent and subsidiaries are found by name from either
// side; an unrelated name is not.
func TestNameRelatedToOrganization(t *testing.T) {
	sess := plugintest.NewSession(t)
	parent := createdOrg(t, sess, "Acme Holdings")
	sub := createdOrg(t, sess, "Acme Widgets")
	sess.Edge(t, parent, rel("subsidiary"), sub)

	if got, ok := nameRelatedToOrganization(sess, sub, []string{"Acme Holdings"}); !ok || got.ID != parent.ID {
		t.Errorf("the parent from its subsidiary = %v, %v", got, ok)
	}
	if got, ok := nameRelatedToOrganization(sess, parent, []string{"Acme Widgets"}); !ok || got.ID != sub.ID {
		t.Errorf("the subsidiary from its parent = %v, %v", got, ok)
	}
	if _, ok := nameRelatedToOrganization(sess, parent, []string{"Northwind Traders"}); ok {
		t.Error("an unrelated name was found")
	}
	if _, ok := nameRelatedToOrganization(sess, nil, []string{"Acme Widgets"}); ok {
		t.Error("a missing organization found a relative")
	}
}

// Another source naming an organization's subsidiary from the organization
// gets the stored subsidiary, not a second one.
func TestCreateOrgAssetFindsTheSubsidiary(t *testing.T) {
	sess := plugintest.NewSession(t)
	parent := createdOrg(t, sess, "Acme Holdings")
	sub := createdOrg(t, sess, "Acme Widgets")
	sess.Edge(t, parent, rel("subsidiary"), sub)
	before := orgCount(t, sess)

	got, err := CreateOrgAsset(sess, parent, rel("subsidiary"), &oamorg.Organization{Name: "ACME WIDGETS"}, srcB)
	if err != nil || got.ID != sub.ID {
		t.Errorf("the subsidiary named by another source = %v, %v; want the stored one", got, err)
	}
	if n := orgCount(t, sess); n != before {
		t.Errorf("%d organizations, want %d", n, before)
	}
}

// registration stores a domain registration with the organization on its
// registrant contact record, and returns the registration and the
// organization.
func registration(t *testing.T, sess *plugintest.Session, domain, orgName string) (*dbt.Entity, *dbt.Entity) {
	t.Helper()
	dr := sess.Asset(t, &oamreg.DomainRecord{Domain: domain, Name: domain, ID: "D-" + domain})
	cr := sess.Asset(t, &oamcon.ContactRecord{DiscoveredAt: "https://rdap.example/domain/" + domain + "/registrant"})
	sess.Edge(t, dr, rel("registrant_contact"), cr)
	o, err := CreateOrgAsset(sess, cr, rel("organization"), &oamorg.Organization{Name: orgName}, srcA)
	if err != nil {
		t.Fatal(err)
	}
	return dr, o
}

// A contact record that shares an ancestor (the registration) with an
// organization of the same name finds it; one with no shared ancestor
// does not.
func TestExistsAndSharesAncestorEntity(t *testing.T) {
	sess := plugintest.NewSession(t)
	dr, o := registration(t, sess, "acme.com", "Acme Corp")

	admin := sess.Asset(t, &oamcon.ContactRecord{DiscoveredAt: "https://rdap.example/domain/acme.com/admin"})
	sess.Edge(t, dr, rel("admin_contact"), admin)
	if got, err := existsAndSharesAncestorEntity(sess, admin, &oamorg.Organization{Name: "Acme Corp"}); err != nil ||
		got.ID != o.ID {
		t.Errorf("the organization of the same registration = %v, %v", got, err)
	}

	other := sess.Asset(t, &oamreg.DomainRecord{Domain: "acme.net", Name: "acme.net", ID: "D-acme.net"})
	stranger := sess.Asset(t, &oamcon.ContactRecord{DiscoveredAt: "https://rdap.example/domain/acme.net/admin"})
	sess.Edge(t, other, rel("admin_contact"), stranger)
	if got, err := existsAndSharesAncestorEntity(sess, stranger, &oamorg.Organization{Name: "Acme Corp"}); err == nil {
		t.Errorf("a record of another registration found %v", got)
	}
	if _, err := existsAndSharesAncestorEntity(sess, admin, &oamorg.Organization{Name: "Northwind Traders"}); err == nil {
		t.Error("a name no organization has was found")
	}
}

// An organization one of whose ancestors this session has queued is found;
// before that, it is not.
func TestExistsAndHasAncestorInSession(t *testing.T) {
	sess := plugintest.NewSession(t)
	dr, o := registration(t, sess, "acme.com", "Acme Corp")

	if got, err := existsAndHasAncestorInSession(sess, &oamorg.Organization{Name: "Acme Corp"}); err == nil {
		t.Fatalf("an organization with nothing queued was found: %v", got)
	}
	if err := sess.Backlog().Enqueue(dr); err != nil {
		t.Fatal(err)
	}
	if got, err := existsAndHasAncestorInSession(sess, &oamorg.Organization{Name: "Acme Corp"}); err != nil ||
		got.ID != o.ID {
		t.Errorf("the organization of a queued registration = %v, %v", got, err)
	}
}

// An organization's identifiers of a type, and the holders of an
// identifier, are read from its id edges; an identifier is dispatched by
// its type and value.
func TestOrganizationIdentifiers(t *testing.T) {
	sess := plugintest.NewSession(t)
	o := createdOrg(t, sess, "Acme Corp")
	other := createdOrg(t, sess, "Acme Widgets")
	lei := sess.Asset(t, &oamgen.Identifier{UniqueID: "lei:5493000EXAMPLE00042", ID: "5493000EXAMPLE00042",
		Type: "lei"})
	duns := sess.Asset(t, &oamgen.Identifier{UniqueID: "duns:000000042", ID: "000000042", Type: "duns"})
	sess.Edge(t, o, rel("id"), lei)
	sess.Edge(t, o, rel("id"), duns)
	sess.Edge(t, other, rel("id"), duns)

	if got := OrgIdentifiers(sess, o, "lei"); len(got) != 1 || got[0].ID != lei.ID {
		t.Errorf("the LEIs = %v", got)
	}
	if got := OrgIdentifiers(sess, other, "lei"); len(got) != 0 {
		t.Errorf("an organization with no LEI has %v", got)
	}
	if got := IdentifierHolders(sess, duns); len(got) != 2 {
		t.Errorf("the identifier's holders = %d, want 2", len(got))
	}

	d := &plugintest.Dispatcher{}
	DispatchIdentifier(&et.Event{Session: sess, Dispatcher: d}, lei)
	DispatchIdentifier(&et.Event{Session: sess, Dispatcher: d}, o)
	if names := d.Names(); len(names) != 1 || names[0] != "lei:5493000EXAMPLE00042" {
		t.Errorf("dispatched %v", names)
	}
}
