// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package rdap

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/openrdap/rdap"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

const (
	registrarHost = "rdap.registrar-example.net"
	rdapHolder    = `{"objectClassName":"entity","handle":"HOLDER-1","roles":["registrant"],` +
		`"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Example Holdings Inc"],` +
		`["kind",{},"text","org"],["email",{},"text","hostmaster@example.net"]]]}`
)

// thinAnswer is a registry's answer about a domain with no registrant and
// a link, of the relation rel, to href.
func thinAnswer(name, rel, href string) string {
	return `{"objectClassName":"domain","handle":"THIN-` + name + `","ldhName":"` + name + `","status":["active"],` +
		rdapEvents + `,"links":[{"rel":"self","href":"https://rdap.example.net/domain/` + name +
		`","type":"application/rdap+json"},{"rel":"` + rel + `","href":"` + href + `","type":"application/rdap+json"}]}`
}

// registrarAnswer is a registrar's answer naming the registrant, about the
// domain ldh.
func registrarAnswer(ldh string) string {
	return `{"objectClassName":"domain","handle":"R-1","ldhName":"` + ldh + `","entities":[` + rdapHolder + `]}`
}

// A registry that keeps no registrant links to the registrar's RDAP server.
// It is asked once about the same domain, and its registrant completes the
// record.
func TestDomainRegistrationAsksTheRegistrar(t *testing.T) {
	rd, sess := newTestRDAP(t)
	web := sess.Web()
	const name = "thin-example.net"
	web.Reply("GET rdap.example.net/domain/"+name, http.StatusOK,
		thinAnswer(name, "related", "https://"+registrarHost+"/domain/"+name))
	web.Reply("GET "+registrarHost+"/domain/"+name, http.StatusOK, registrarAnswer(strings.ToUpper(name)))

	ev := registration(t, sess, rd.domain.check, sess.Asset(t, &oamdns.FQDN{Name: name}))
	detail(t, sess, rd.domrec, ev)
	if rc := outgoing(t, sess, ev.Entity, "registrant_contact"); len(rc) != 1 {
		t.Fatalf("%d registrant contacts from the registrar's answer; requests %v", len(rc), web.Requests())
	}
	asked := slices.DeleteFunc(web.Requests(), func(r string) bool { return !strings.Contains(r, registrarHost) })
	if len(asked) != 1 {
		t.Errorf("the registrar was asked %d times: %v", len(asked), asked)
	}
	// the record links its own RDAP address, as the records of networks do
	if u := outgoing(t, sess, ev.Entity, "rdap_url"); len(u) != 1 {
		t.Errorf("%d RDAP URLs linked to the domain record", len(u))
	}
}

// The registrar is not asked over plain HTTP, through a link of another
// relation, or when the registry names the registrant; and an answer about
// another domain adds nothing.
func TestTheRegistrarIsAskedOnlyWhenItCanBeTrusted(t *testing.T) {
	rd, sess := newTestRDAP(t)
	web := sess.Web()
	web.Reply("GET "+registrarHost+"/domain/", http.StatusOK, registrarAnswer("thin-example.net"))

	for name, answer := range map[string]string{
		"plain-example.net":  thinAnswer("plain-example.net", "related", "http://"+registrarHost+"/domain/plain-example.net"),
		"about-example.net":  thinAnswer("about-example.net", "about", "https://"+registrarHost+"/domain/about-example.net"),
		"other-example.net":  thinAnswer("other-example.net", "related", "https://"+registrarHost+"/domain/other-example.net"),
		"listed-example.net": thinAnswer("listed-example.net", "related", "https://"+registrarHost+"/domain/listed-example.net"),
	} {
		if name == "listed-example.net" {
			// the registry names a registrant itself
			answer = strings.Replace(answer, `"status":["active"]`, `"status":["active"],"entities":[`+rdapOrg+`]`, 1)
		}
		web.Reply("GET rdap.example.net/domain/"+name, http.StatusOK, answer)

		before := len(web.Requests())
		ev := registration(t, sess, rd.domain.check, sess.Asset(t, &oamdns.FQDN{Name: name}))
		asked := slices.ContainsFunc(web.Requests()[before:], func(r string) bool { return strings.Contains(r, registrarHost) })
		if want := name == "other-example.net"; asked != want {
			t.Errorf("%s: the registrar was asked: %v, want %v", name, asked, want)
		}

		domain, ok := ev.Meta.(*rdap.Domain)
		if !ok {
			t.Fatalf("%s: the event carries %T", name, ev.Meta)
		}
		if want := name == "listed-example.net"; hasRole(domain.Entities, "registrant") != want {
			t.Errorf("%s: a registrant in the answer: %v, want %v", name, !want, want)
		}
	}
}

func TestRegistrarLink(t *testing.T) {
	link := func(rel, href, mediaType string) []rdap.Link {
		return []rdap.Link{{Rel: "self", Href: "https://rdap.example.net/domain/example.net", Type: rdapMediaType},
			{Rel: rel, Href: href, Type: mediaType}}
	}
	if u := registrarLink(link("Related", " https://"+registrarHost+"/domain/example.net ", rdapMediaType)); u == nil ||
		u.Hostname() != registrarHost {
		t.Errorf("the registrar's link was not taken: %v", u)
	}
	for what, links := range map[string][]rdap.Link{
		"plain HTTP":       link("related", "http://"+registrarHost+"/domain/example.net", rdapMediaType),
		"credentials":      link("related", "https://user:secret@"+registrarHost+"/domain/example.net", rdapMediaType),
		"no host":          link("related", "https:///domain/example.net", rdapMediaType),
		"a web page":       link("related", "https://"+registrarHost+"/whois", "text/html"),
		"another relation": link("alternate", "https://"+registrarHost+"/domain/example.net", rdapMediaType),
		"no link":          nil,
	} {
		if u := registrarLink(links); u != nil {
			t.Errorf("%s: %s was taken", what, u)
		}
	}
}

// A registrar's contact often has no kind. It is still linked to its record,
// and its organization is read from the card's org.
func TestAContactWithoutAKindIsRead(t *testing.T) {
	rd, sess := newTestRDAP(t)
	web := sess.Web()
	const name = "kindless-example.net"
	web.Reply("GET rdap.example.net/domain/"+name, http.StatusOK,
		thinAnswer(name, "related", "https://"+registrarHost+"/domain/"+name))
	web.Reply("GET "+registrarHost+"/domain/"+name, http.StatusOK, `{"objectClassName":"domain","handle":"R-2",`+
		`"ldhName":"`+name+`","entities":[{"objectClassName":"entity","handle":"HOLDER-2","roles":["registrant"],`+
		`"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Domain Administrator"],`+
		`["org",{},"text","Example Holdings Inc"]]]},{"objectClassName":"entity","roles":["technical"],`+
		`"vcardArray":["vcard",[["version",{},"text","4.0"]]]}]}`)

	ev := registration(t, sess, rd.domain.check, sess.Asset(t, &oamdns.FQDN{Name: name}))
	detail(t, sess, rd.domrec, ev)
	rc := outgoing(t, sess, ev.Entity, "registrant_contact")
	if len(rc) != 1 {
		t.Fatalf("%d registrant contacts linked to the record", len(rc))
	}
	// an organization is stored under the form its name is compared in
	orgs := outgoing(t, sess, rc[0], "organization")
	if want := semantics.OrgNameKey("Example Holdings Inc"); len(orgs) != 1 ||
		orgs[0].Asset.(*oamorg.Organization).Name != want {
		t.Errorf("the registrant's organization: %d found, want one named %q", len(orgs), want)
	}
	// a card with nothing to read is linked all the same
	if tc := outgoing(t, sess, ev.Entity, "technical_contact"); len(tc) != 1 {
		t.Errorf("%d technical contacts linked to the record", len(tc))
	}
}

func TestContactKind(t *testing.T) {
	card := func(props ...[2]string) *rdap.VCard {
		v := &rdap.VCard{}
		for _, p := range props {
			v.Properties = append(v.Properties, &rdap.VCardProperty{Name: p[0], Value: p[1]})
		}
		return v
	}
	for _, tc := range []struct {
		card       *rdap.VCard
		kind, name string
	}{
		{card([2]string{"kind", "org"}, [2]string{"fn", "Example Networks Inc"}), "org", "Example Networks Inc"},
		{card([2]string{"fn", "Domain Administrator"}, [2]string{"org", "Example Holdings Inc"}), "org", "Example Holdings Inc"},
		{card([2]string{"fn", "Pat Example"}), "individual", "Pat Example"},
		{card([2]string{"kind", "individual"}, [2]string{"fn", "Pat Example"}, [2]string{"org", "Example Holdings Inc"}),
			"individual", "Pat Example"},
		{card(), "", ""},
	} {
		if kind, name := contactKind(tc.card); kind != tc.kind || name != tc.name {
			t.Errorf("contactKind(%s) = %q, %q; want %q, %q", tc.card, kind, name, tc.kind, tc.name)
		}
	}
}
