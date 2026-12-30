// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package whois

import (
	"context"
	"slices"
	"testing"
	"time"

	whoisparser "github.com/likexian/whois-parser"
	"github.com/owasp-amass/amass/v6/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/amass/v6/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamcon "github.com/owasp-amass/open-asset-model/contact"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
)

// newDomrec returns the domain record handler as Start makes it.
func newDomrec(p *whois) *domrec {
	return &domrec{name: p.name + "-Domain-Record-Handler", plugin: p, transforms: []string{
		string(oam.FQDN), string(oam.URL), string(oam.ContactRecord), string(oam.Person),
		string(oam.Organization), string(oam.StreetAddress), string(oam.Identifier), string(oam.Phone)}}
}

// ends returns the entities the edges of the label lead to from ent.
func ends(t *testing.T, sess *plugintest.Session, ent *dbt.Entity, label string) []*dbt.Entity {
	t.Helper()
	ctx := context.Background()
	edges, err := sess.DB().OutgoingEdges(ctx, ent, time.Time{}, label)
	if err != nil {
		return nil
	}
	var out []*dbt.Entity
	for _, edge := range edges {
		if a, err := sess.DB().FindEntityById(ctx, edge.ToEntity.ID); err == nil {
			out = append(out, a)
		}
	}
	return out
}

func endKeys(t *testing.T, sess *plugintest.Session, ent *dbt.Entity, label string) []string {
	t.Helper()
	var out []string
	for _, e := range ends(t, sess, ent, label) {
		out = append(out, e.Asset.Key())
	}
	slices.Sort(out)
	return out
}

// domainRecordEvent stores the registration of acme.com and returns the
// event that carries the parsed record with it.
func domainRecordEvent(t *testing.T, info *whoisparser.WhoisInfo) (*plugintest.Session, *et.Event) {
	t.Helper()
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	dr := sess.Asset(t, &oamreg.DomainRecord{Domain: "acme.com", Name: "acme.com", ID: "D-acme.com",
		WhoisServer: "http://WHOIS.example.net"})
	return sess, &et.Event{Name: "acme.com WHOIS domain record", Meta: info, Entity: dr, Session: sess,
		Dispatcher: &plugintest.Dispatcher{}}
}

// The parsed record's name servers are stored as names, whatever their case
// or padding, and what is not a name is dropped; its WHOIS server is
// stored; each contact is stored as a contact record, and the registrant's
// organization is linked to it.
func TestDomainRecordStoresTheParsedRecord(t *testing.T) {
	sess, e := domainRecordEvent(t, &whoisparser.WhoisInfo{
		Domain: &whoisparser.Domain{Domain: "acme.com",
			NameServers: []string{" NS1.ACME.COM ", "ns2.acme.com", "not a name; <script>", ""}},
		Registrant: &whoisparser.Contact{Name: "Jane Doe", Organization: "Acme Corporation", Street: "1 Main St",
			City: "Springfield", Province: "IL", PostalCode: "62701", Country: "US", Email: "hostmaster@acme.com"},
		Technical: &whoisparser.Contact{Name: "Acme Hostmaster", Email: "hostmaster@acme.com"},
	})
	if err := newDomrec(NewWHOIS().(*whois)).check(e); err != nil {
		t.Fatal(err)
	}

	if got := endKeys(t, sess, e.Entity, "name_server"); !slices.Equal(got, []string{"ns1.acme.com", "ns2.acme.com"}) {
		t.Errorf("name servers = %v", got)
	}
	if got := endKeys(t, sess, e.Entity, "whois_server"); !slices.Equal(got, []string{"whois.example.net"}) {
		t.Errorf("WHOIS server = %v", got)
	}

	regs := ends(t, sess, e.Entity, "registrant_contact")
	if len(regs) != 1 {
		t.Fatalf("%d registrant contact records stored", len(regs))
	}
	if cr, ok := regs[0].Asset.(*oamcon.ContactRecord); !ok ||
		cr.DiscoveredAt != "http://WHOIS.example.net, acme.com, Registrant Contact Info" {
		t.Errorf("the registrant contact record = %+v", regs[0].Asset)
	}
	// an organization is stored under its normalized name
	var orgs []string
	for _, o := range ends(t, sess, regs[0], "organization") {
		if org, ok := o.Asset.(*oamorg.Organization); ok {
			orgs = append(orgs, org.Name)
		}
	}
	if !slices.Contains(orgs, semantics.OrgNameKey("Acme Corporation")) {
		t.Errorf("the registrant's organizations = %v", orgs)
	}
	if n := len(ends(t, sess, e.Entity, "technical_contact")); n != 1 {
		t.Errorf("%d technical contact records stored", n)
	}
	if n := len(ends(t, sess, e.Entity, "admin_contact")); n != 0 {
		t.Errorf("%d admin contact records stored for a record with none", n)
	}
}

// A registrant contact that is a placeholder (a privacy redaction) is not
// stored; the record's other contacts are.
func TestDomainRecordSkipsAPlaceholderRegistrant(t *testing.T) {
	sess, e := domainRecordEvent(t, &whoisparser.WhoisInfo{
		Domain:     &whoisparser.Domain{Domain: "acme.com"},
		Registrant: &whoisparser.Contact{Name: "REDACTED FOR PRIVACY", Organization: "REDACTED FOR PRIVACY"},
		Billing:    &whoisparser.Contact{Name: "Acme Accounts", Email: "billing@acme.com"},
	})
	if err := newDomrec(NewWHOIS().(*whois)).check(e); err != nil {
		t.Fatal(err)
	}
	if n := len(ends(t, sess, e.Entity, "registrant_contact")); n != 0 {
		t.Errorf("a placeholder registrant was stored %d times", n)
	}
	if n := len(ends(t, sess, e.Entity, "billing_contact")); n != 1 {
		t.Errorf("%d billing contact records stored", n)
	}
}

// Without a parsed record the handler sends on what is stored for the
// registration, and stores nothing new.
func TestDomainRecordWithoutAParsedRecord(t *testing.T) {
	sess, e := domainRecordEvent(t, nil)
	e.Meta = nil
	if err := newDomrec(NewWHOIS().(*whois)).check(e); err != nil {
		t.Fatal(err)
	}
	if n := len(ends(t, sess, e.Entity, "name_server")); n != 0 {
		t.Errorf("%d name servers stored with no record", n)
	}
}
