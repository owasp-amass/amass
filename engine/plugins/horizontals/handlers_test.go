// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package horizontals

import (
	"context"
	"net/netip"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph"
	dbt "github.com/owasp-amass/asset-db/types"
	oamcert "github.com/owasp-amass/open-asset-model/certificate"
	oamcon "github.com/owasp-amass/open-asset-model/contact"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

// handlerSession returns a session where every asset type is judged at
// confidence 100, except names, which are admitted at any score and not
// queued (as transforms does), and the plugin, with no scheduled passes and
// no journal.
func handlerSession(t *testing.T) (*plugintest.Session, *horizPlugin) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	sess.Config().Transformations["fqdn->all"].Confidence = 0
	sess.Config().AI = &config.AISettings{Attribution: config.AttributionOff}
	h := NewHorizontals().(*horizPlugin)
	h.reevals = nil
	return sess, h
}

// acmeContact stores a contact record naming Acme Corporation and its
// headquarters, and returns the three.
func acmeContact(t *testing.T, sess *plugintest.Session, at string) (cr, org, hq *dbt.Entity) {
	t.Helper()
	cr = sess.Asset(t, &oamcon.ContactRecord{DiscoveredAt: at})
	org = sess.Asset(t, &oamorg.Organization{ID: "org-acme", Name: "Acme Corporation"})
	hq = sess.Asset(t, &oamcon.StreetAddress{Address: "1 Main St Springfield IL 62701 US", StreetName: "Main St",
		BuildingNumber: "1", City: "Springfield", Province: "IL", PostalCode: "62701", Country: "US"})
	sess.Edge(t, cr, link("organization"), org)
	sess.Edge(t, cr, link("street_address"), hq)
	return cr, org, hq
}

// registeredTo stores the registration of domain with cr as its registrant
// contact, and the domain's name.
func registeredTo(t *testing.T, sess *plugintest.Session, domain string, cr *dbt.Entity) *dbt.Entity {
	t.Helper()
	dr := sess.Asset(t, &oamreg.DomainRecord{Domain: domain, Name: domain, ID: "D-" + domain})
	sess.Edge(t, dr, link("registrant_contact"), cr)
	sess.Asset(t, &oamdns.FQDN{Name: domain})
	return dr
}

// A registration in scope brings its registrant organization and address
// into scope, whichever registry kept it.
func TestRegistrationInScopeAdmitsItsRegistrant(t *testing.T) {
	cidr := netip.MustParsePrefix("192.0.2.0/24")
	for name, tc := range map[string]struct {
		scope  func(et.Scope)
		record func(*testing.T, *plugintest.Session, *dbt.Entity) *dbt.Entity
	}{
		"domain": {func(s et.Scope) { s.AddDomain("acme.com") },
			func(t *testing.T, sess *plugintest.Session, cr *dbt.Entity) *dbt.Entity {
				return registeredTo(t, sess, "acme.com", cr)
			}},
		"autonomous system": {func(s et.Scope) { s.AddASN(64500) },
			func(t *testing.T, sess *plugintest.Session, cr *dbt.Entity) *dbt.Entity {
				r := sess.Asset(t, &oamreg.AutnumRecord{Number: 64500, Handle: "AS64500", Name: "ACME-AS"})
				sess.Edge(t, r, link("registrant_contact"), cr)
				return r
			}},
		"netblock": {func(s et.Scope) { s.AddCIDR(cidr.String()) },
			func(t *testing.T, sess *plugintest.Session, cr *dbt.Entity) *dbt.Entity {
				r := sess.Asset(t, &oamreg.IPNetRecord{CIDR: cidr, Handle: "NET-192-0-2-0-1", Type: "IPv4",
					StartAddress: netip.MustParseAddr("192.0.2.0"), EndAddress: netip.MustParseAddr("192.0.2.255"),
					Name: "ACME-NET"})
				sess.Edge(t, r, link("registrant_contact"), cr)
				return r
			}},
	} {
		t.Run(name, func(t *testing.T) {
			sess, h := handlerSession(t)
			tc.scope(sess.Scope())
			cr, org, hq := acmeContact(t, sess, "https://rdap.example/"+name)
			rec := tc.record(t, sess, cr)
			if !h.isEntityInScope(sess, rec) || h.isEntityInScope(sess, org) || h.isEntityInScope(sess, hq) {
				t.Fatal("the registration should start in scope, its registrant outside it")
			}

			rr := &horRegRec{name: h.name + "-Registration-Handler", plugin: h}
			if err := rr.check(&et.Event{Name: name, Entity: rec, Session: sess}); err != nil {
				t.Fatal(err)
			}
			if !h.isEntityInScope(sess, org) {
				t.Error("the registrant organization was not admitted")
			}
			if !h.isEntityInScope(sess, hq) {
				t.Error("the registrant's address was not admitted")
			}
		})
	}
}

// A registration outside the scope whose registrant is outside it too
// admits nothing; one whose registrant is in scope is scored with the
// organization's other evidence, and its domain admitted when that is
// enough.
func TestRegistrationOutOfScope(t *testing.T) {
	sess, h := handlerSession(t)
	cr, org, hq := acmeContact(t, sess, "https://rdap.example/domain/acme.net")
	dr := registeredTo(t, sess, "acme.net", cr)
	rr := &horRegRec{name: h.name + "-Registration-Handler", plugin: h}

	if err := rr.check(&et.Event{Name: "acme.net", Entity: dr, Session: sess}); err != nil {
		t.Fatal(err)
	}
	if inScope(sess, "acme.net") || h.isEntityInScope(sess, org) || h.isEntityInScope(sess, hq) {
		t.Fatal("a registration with no tie to the scope admitted something")
	}

	sess.Scope().AddOrgByName("Acme Corporation")
	// a certificate authority put the organization in a certificate for
	// acme.net: with its registration, a second party
	certificateOf(t, sess, org, "aa11", "www.acme.net")
	if err := rr.check(&et.Event{Name: "acme.net", Entity: dr, Session: sess}); err != nil {
		t.Fatal(err)
	}
	if !inScope(sess, "acme.net") {
		t.Error("the registration of the organization in scope was not scored into scope")
	}
	if !h.isEntityInScope(sess, hq) {
		t.Error("the registrant's address was not admitted")
	}
}

// A certificate whose subject organization is in scope scores the
// organization's domains; one whose organization is not, that names no
// subject, or that no public authority issued does nothing.
func TestCertificateOfAnOrganizationInScope(t *testing.T) {
	for _, tc := range []struct {
		name    string
		inScope bool
		cn      string
		issuer  string
		want    bool
	}{
		{"organization in scope", true, "www.acme.net", "", true},
		{"a verified certificate", true, "www.acme.net", graph.IssuerVerified, true},
		{"a certificate no authority issued", true, "www.acme.net", graph.IssuerUnverified, false},
		{"organization outside the scope", false, "www.acme.net", "", false},
		{"no subject common name", true, "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sess, h := handlerSession(t)
			cr, org, _ := acmeContact(t, sess, "https://rdap.example/domain/acme.net")
			registeredTo(t, sess, "acme.net", cr)
			if tc.inScope {
				sess.Scope().AddOrgByName("Acme Corporation")
			}

			subj := sess.Asset(t, &oamcon.ContactRecord{DiscoveredAt: "https://ct.example/bb20"})
			sess.Edge(t, subj, link("organization"), org)
			cert := sess.Asset(t, &oamcert.TLSCertificate{Version: "3", SerialNumber: "bb20",
				SubjectCommonName: tc.cn})
			sess.Edge(t, cert, link("subject_contact"), subj)
			support.AddProperty(context.Background(), sess, cert, graph.IssuerCheckProp, tc.issuer,
				&et.Source{Name: "Example", Confidence: 100})
			if tc.cn != "" {
				sess.Edge(t, cert, link("common_name"), sess.Asset(t, &oamdns.FQDN{Name: tc.cn}))
			}

			hc := &horTlsCert{name: h.name + "-TLS-Handler", plugin: h}
			if err := hc.check(&et.Event{Name: "bb20", Entity: cert, Session: sess}); err != nil {
				t.Fatal(err)
			}
			if got := inScope(sess, "acme.net"); got != tc.want {
				t.Errorf("acme.net in scope = %v, want %v", got, tc.want)
			}
		})
	}
}

// An organization in scope scores its domains and brings the other
// organizations and addresses on its contact records into scope; a privacy
// service, and an organization outside the scope with no tie to it, do
// nothing.
func TestOrganizationHandler(t *testing.T) {
	sess, h := handlerSession(t)
	cr, org, hq := acmeContact(t, sess, "https://rdap.example/domain/acme.net")
	parent := sess.Asset(t, &oamorg.Organization{ID: "org-parent", Name: "Northwind Holdings"})
	sess.Edge(t, cr, link("organization"), parent)
	registeredTo(t, sess, "acme.net", cr)
	certificateOf(t, sess, org, "cc30", "www.acme.net")
	ho := &horOrg{name: h.name + "-Organization-Handler", plugin: h}

	// outside the scope, with nothing tying it to the scope
	if err := ho.check(&et.Event{Name: "Acme Corporation", Entity: org, Session: sess}); err != nil {
		t.Fatal(err)
	}
	if inScope(sess, "acme.net") || h.isEntityInScope(sess, parent) || h.isEntityInScope(sess, hq) {
		t.Fatal("an organization outside the scope widened it")
	}

	sess.Scope().AddOrgByName("Acme Corporation")
	if err := ho.check(&et.Event{Name: "Acme Corporation", Entity: org, Session: sess}); err != nil {
		t.Fatal(err)
	}
	if !inScope(sess, "acme.net") {
		t.Error("the organization's domain was not scored into scope")
	}
	if !h.isEntityInScope(sess, parent) || !h.isEntityInScope(sess, hq) {
		t.Error("the contact record's other organization and address were not admitted")
	}

	// a privacy service named on a contact record anchors nothing
	sess2, h2 := handlerSession(t)
	proxy := sess2.Asset(t, &oamorg.Organization{ID: "org-proxy", Name: "Domains By Proxy, LLC"})
	pcr := sess2.Asset(t, &oamcon.ContactRecord{DiscoveredAt: "https://rdap.example/domain/stranger.example"})
	sess2.Edge(t, pcr, link("organization"), proxy)
	registeredTo(t, sess2, "stranger.example", pcr)
	sess2.Scope().AddOrgByName("Domains By Proxy, LLC")
	if err := (&horOrg{name: h2.name, plugin: h2}).check(&et.Event{Entity: proxy, Session: sess2}); err != nil {
		t.Fatal(err)
	}
	if inScope(sess2, "stranger.example") {
		t.Error("a privacy service widened the scope")
	}
}

// An address the run was given brings the organizations on the contact
// records that use it into scope.
func TestStreetAddressHandler(t *testing.T) {
	sess, h := handlerSession(t)
	_, org, hq := acmeContact(t, sess, "https://rdap.example/entity/ACME-1")
	hs := &horStreetAddress{name: h.name + "-StreetAddress-Handler", plugin: h}

	if err := hs.check(&et.Event{Entity: hq, Session: sess}); err != nil {
		t.Fatal(err)
	}
	if h.isEntityInScope(sess, org) {
		t.Fatal("an address outside the scope widened it")
	}

	sess.Scope().AddStreetAddress(hq.Asset.(*oamcon.StreetAddress))
	if !h.isEntityInScope(sess, hq) {
		t.Fatal("the address was not put in scope")
	}
	if err := hs.check(&et.Event{Entity: hq, Session: sess}); err != nil {
		t.Fatal(err)
	}
	if !h.isEntityInScope(sess, org) {
		t.Error("the organization at the address was not admitted")
	}
}

// A registration outside the scope that names an organization in scope is
// its writer's word: the address it gives is not admitted, by the
// registration handler, the organization's, the address's own or the
// association rule, so the party registered at that address and its
// network stay out. Once the domain it registers is in scope, the address
// is admitted, and still only records in scope speak at it.
func TestRegistrationOutsideTheScopeAdmitsNothingElse(t *testing.T) {
	sess, h := handlerSession(t)
	for _, tr := range sess.Config().Transformations {
		tr.Confidence = 50 // the default policy
	}
	sess.Config().Transformations["fqdn->all"].Confidence = 0
	sess.Scope().AddDomain("acme.com")
	cr, org, _ := acmeContact(t, sess, "https://rdap.example/domain/acme.com")
	rr := &horRegRec{name: h.name + "-Registration-Handler", plugin: h}
	if err := rr.check(&et.Event{Name: "acme.com", Entity: registeredTo(t, sess, "acme.com", cr), Session: sess}); err != nil {
		t.Fatal(err)
	}
	if !h.isEntityInScope(sess, org) {
		t.Fatal("the registrant of the domain in scope was not admitted")
	}

	// a domain registered in the organization's name, at another party's address
	scr := sess.Asset(t, &oamcon.ContactRecord{DiscoveredAt: "https://rdap.example/domain/stranger.example"})
	sess.Edge(t, scr, link("organization"), org)
	elm := sess.Asset(t, &oamcon.StreetAddress{Address: "9 Elm St Utica NY 13502 US", StreetName: "Elm St",
		BuildingNumber: "9", City: "Utica", Province: "NY", PostalCode: "13502", Country: "US"})
	sess.Edge(t, scr, link("street_address"), elm)
	sdr := registeredTo(t, sess, "stranger.example", scr)

	// the other party: a network registered to it at that address
	ncr := sess.Asset(t, &oamcon.ContactRecord{DiscoveredAt: "https://rdap.example/ip/198.51.100.0"})
	hosting := sess.Asset(t, &oamorg.Organization{ID: "org-utica", Name: "Utica Hosting"})
	sess.Edge(t, ncr, link("organization"), hosting)
	sess.Edge(t, ncr, link("street_address"), elm)
	cidr := netip.MustParsePrefix("198.51.100.0/24")
	nr := sess.Asset(t, &oamreg.IPNetRecord{CIDR: cidr, Handle: "NET-198-51-100-0-1", Type: "IPv4",
		StartAddress: netip.MustParseAddr("198.51.100.0"), EndAddress: netip.MustParseAddr("198.51.100.255"),
		Name: "UTICA-NET"})
	sess.Edge(t, nr, link("registrant_contact"), ncr)
	sess.Asset(t, &oamnet.Netblock{CIDR: cidr, Type: "IPv4"})

	hs := &horStreetAddress{name: h.name + "-StreetAddress-Handler", plugin: h}
	ho := &horOrg{name: h.name + "-Organization-Handler", plugin: h}
	events := func() {
		t.Helper()
		for _, err := range []error{
			rr.check(&et.Event{Name: "stranger.example", Entity: sdr, Session: sess}),
			hs.check(&et.Event{Entity: elm, Session: sess}),
			ho.check(&et.Event{Entity: org, Session: sess}),
			ho.check(&et.Event{Entity: hosting, Session: sess}),
			rr.check(&et.Event{Name: "198.51.100.0/24", Entity: nr, Session: sess}),
		} {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	network := func() bool {
		_, conf := sess.Scope().IsAssetInScope(&oamnet.Netblock{CIDR: cidr, Type: "IPv4"}, 0)
		return conf > 0
	}

	events()
	if inScope(sess, "stranger.example") {
		t.Error("the registration's own word admitted its domain")
	}
	if h.isEntityInScope(sess, elm) {
		t.Error("a registration outside the scope admitted the address it gives")
	}
	if h.isEntityInScope(sess, hosting) || network() {
		t.Error("a registration outside the scope brought another party into scope")
	}

	// the domain is admitted, as a person's approval would: its
	// registration speaks now
	sess.Scope().AddDomain("stranger.example")
	events()
	if !h.isEntityInScope(sess, elm) {
		t.Error("the address of a registration in scope was not admitted")
	}
	if h.isEntityInScope(sess, hosting) || network() {
		t.Error("a record outside the scope spoke at an address the run admitted")
	}
}

// The organization a run admitted as its domain's registrant is one record
// to a name, so a namesake's registry records name it too. A netblock
// whose registrant contact shares the phone number of the domain's is the
// organization's and is added; one that shares only the name is left for
// review. For an organization the run was given, the name is the person's
// word, and both are added.
func TestANamesakesNetworkIsLeftForReview(t *testing.T) {
	own, other := netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24")
	for _, given := range []bool{false, true} {
		sess, h := handlerSession(t)
		for _, tr := range sess.Config().Transformations {
			tr.Confidence = 50 // the default policy
		}
		sess.Config().Transformations["fqdn->all"].Confidence = 0
		sess.Scope().AddDomain("acme.com")
		if given {
			sess.Scope().AddOrgByName("Acme Corporation")
		}
		cr, org, _ := acmeContact(t, sess, "https://rdap.example/domain/acme.com")
		phone := sess.Asset(t, &oamcon.Phone{Raw: "+13155550100", E164: "+13155550100"})
		sess.Edge(t, cr, link("phone"), phone)
		rr := &horRegRec{name: h.name + "-Registration-Handler", plugin: h}
		if err := rr.check(&et.Event{Name: "acme.com", Entity: registeredTo(t, sess, "acme.com", cr), Session: sess}); err != nil {
			t.Fatal(err)
		}

		network := func(cidr netip.Prefix, handle string, details ...*dbt.Entity) {
			ncr := sess.Asset(t, &oamcon.ContactRecord{DiscoveredAt: "https://rdap.example/ip/" + handle})
			sess.Edge(t, ncr, link("organization"), org)
			for _, d := range details {
				sess.Edge(t, ncr, link("phone"), d)
			}
			rec := sess.Asset(t, &oamreg.IPNetRecord{CIDR: cidr, Handle: handle, Type: "IPv4",
				StartAddress: cidr.Addr(), EndAddress: cidr.Addr(), Name: handle})
			sess.Edge(t, rec, link("registrant_contact"), ncr)
			sess.Asset(t, &oamnet.Netblock{CIDR: cidr, Type: "IPv4"})
		}
		network(own, "ACME-NET", phone)
		network(other, "ACME-EU", sess.Asset(t, &oamcon.Phone{Raw: "+442079460000", E164: "+442079460000"}))

		h.expandRelatedInfrastructure(&et.Event{Session: sess, Entity: org}, org)
		in := func(cidr netip.Prefix) bool {
			_, conf := sess.Scope().IsAssetInScope(&oamnet.Netblock{CIDR: cidr, Type: "IPv4"}, 0)
			return conf > 0
		}
		if !in(own) {
			t.Errorf("given %t: the netblock that shares the registrant's phone number was not added", given)
		}
		if got := in(other); got != given {
			t.Errorf("given %t: the namesake's netblock in scope = %v", given, got)
		}
	}
}

// Under a policy that admits nothing the handlers do nothing.
func TestHandlersUnderAPolicyThatAdmitsNothing(t *testing.T) {
	sess, h := handlerSession(t)
	sess.Config().ApplyStrictPolicy()
	sess.Scope().AddDomain("acme.com")
	cr, org, _ := acmeContact(t, sess, "https://rdap.example/domain/acme.com")
	dr := registeredTo(t, sess, "acme.com", cr)
	if err := (&horRegRec{name: h.name, plugin: h}).check(&et.Event{Entity: dr, Session: sess}); err != nil {
		t.Fatal(err)
	}
	if h.isEntityInScope(sess, org) {
		t.Error("a policy that admits nothing admitted the registrant")
	}
}

// websiteOf stores the organization's official website, as the Wikidata
// collector does (Organization --website--> URL).
func websiteOf(t *testing.T, sess *plugintest.Session, org *dbt.Entity, host string) {
	t.Helper()
	u := sess.Asset(t, &oamurl.URL{Raw: "https://" + host + "/", Scheme: "https", Host: host, Path: "/"})
	sess.Edge(t, org, link("website"), u)
}

// An organization outside the scope whose official website is in scope (a
// target whose registrant is hidden) anchors the domain expansion: its
// related domains are weighed, while it stays outside the scope. One whose
// website is elsewhere anchors nothing.
func TestOrganizationAnchoredByItsWebsite(t *testing.T) {
	for _, tc := range []struct {
		name    string
		website string
		want    bool
	}{
		{"website in scope", "www.acme.com", true},
		{"website elsewhere", "www.acme.example", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sess, h := handlerSession(t)
			sess.Scope().AddDomain("acme.com")
			cr, org, _ := acmeContact(t, sess, "https://rdap.example/domain/acme.net")
			registeredTo(t, sess, "acme.net", cr)
			certificateOf(t, sess, org, "dd40", "www.acme.net")
			websiteOf(t, sess, org, tc.website)

			if err := (&horOrg{name: h.name, plugin: h}).check(&et.Event{Entity: org, Session: sess}); err != nil {
				t.Fatal(err)
			}
			if got := inScope(sess, "acme.net"); got != tc.want {
				t.Errorf("acme.net in scope = %v, want %v", got, tc.want)
			}
			if h.isEntityInScope(sess, org) {
				t.Error("the anchoring organization joined the scope")
			}
			if got := h.websiteAnchor(sess, org) != ""; got != tc.want {
				t.Errorf("anchored = %v, want %v", got, tc.want)
			}
		})
	}
}
