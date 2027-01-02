// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/graphtest"
)

// privacyOrg is what a registration names when a privacy service stands in
// for the registrant.
const privacyOrg = "c/o whoisproxy.example"

// A privacy service named as the registrant of a network, or of the domain
// a name is an alias to, hosts nothing: the party is named by what lies
// behind it.
func TestPrivacyServiceIsNoHostingParty(t *testing.T) {
	g := graphtest.VendorFixture()
	add := func(id, typ string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: content}
	}
	link := func(from, label, to string, rr int) {
		r := graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to, Label: label, Type: "SimpleRelation"}
		if rr > 0 {
			r.Type, r.Content = "BasicDNSRelation", map[string]any{"header": map[string]any{"rr_type": rr}}
		}
		g.Links = append(g.Links, r)
	}
	add("proxy", "Organization", map[string]any{"name": privacyOrg})
	add("cr-proxy", "ContactRecord", map[string]any{"discovered_at": "whois"})
	link("cr-proxy", "organization", "proxy", 0)

	add("a.owasp.org", "FQDN", map[string]any{"name": "a.owasp.org"})
	link("owasp.org", "node", "a.owasp.org", 0)
	add("ip-x", "IPAddress", map[string]any{"address": "198.51.100.7"})
	add("nb-x", "Netblock", map[string]any{"cidr": "198.51.100.0/24"})
	add("rec-x", "IPNetRecord", map[string]any{"name": "UTICA-NET", "cidr": "198.51.100.0/24"})
	link("a.owasp.org", "dns_record", "ip-x", 1)
	link("nb-x", "contains", "ip-x", 0)
	link("nb-x", "registration", "rec-x", 0)
	link("rec-x", "registrant_contact", "cr-proxy", 0)

	add("b.owasp.org", "FQDN", map[string]any{"name": "b.owasp.org"})
	link("owasp.org", "node", "b.owasp.org", 0)
	add("acme.example", "FQDN", map[string]any{"name": "acme.example"})
	add("dr-acme", "DomainRecord", map[string]any{"domain": "acme.example"})
	link("b.owasp.org", "dns_record", "acme.example", 5)
	link("acme.example", "registration", "dr-acme", 0)
	link("dr-acme", "registrant_contact", "cr-proxy", 0)

	r, err := FindNetworkInfrastructure(context.Background(), g,
		graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}, g.Assets["owasp.org"], LensLimits{})
	if err != nil {
		t.Fatal(err)
	}
	parties := map[string]string{}
	for _, p := range r.Paths {
		parties[p.Name] = p.Party
		if p.HolderID == "proxy" {
			t.Errorf("the privacy service holds the network of %s", p.Name)
		}
	}
	for _, h := range r.Hosting {
		if strings.Contains(h.Party, "whoisproxy") {
			t.Errorf("the privacy service is a hosting party: %+v", h)
		}
	}
	// by its own registration's name, and by the domain of the alias
	for name, want := range map[string]string{"a.owasp.org": "UTICA-NET", "b.owasp.org": "acme.example"} {
		if parties[name] != want {
			t.Errorf("%s is hosted by %q, want %q", name, parties[name], want)
		}
	}
}

// An asset's hosts leave out a privacy service the wider block around it is
// registered to.
func TestPrivacyServiceIsNoHost(t *testing.T) {
	var h Hosting
	org := graph.Asset{ID: "proxy", Type: "Organization", Content: map[string]any{"name": privacyOrg}}
	h.addHost(AssetOwner{Org: org, StandIn: standIn(org)}, "address space", "198.51.100.0/24", Ownership{})
	if len(h.Hosts) != 0 {
		t.Errorf("hosts = %+v, want none", h.Hosts)
	}
}

// An operator's networks registered through a privacy service give it no
// parent.
func TestPrivacyServiceIsNoOperatorParent(t *testing.T) {
	g := graphtest.NewOrgGraph()
	g.Org("proxy", privacyOrg, "", "", "")
	g.Contact("proxy", "cr-proxy", "")
	g.Org("cloud", "acme cloud", "", "", "")
	for n := 1; n <= 4; n++ {
		id, rec := fmt.Sprintf("nb%d", n), fmt.Sprintf("rec%d", n)
		g.Graph.Assets[id] = graph.Asset{ID: id, Type: "Netblock", Key: id,
			Content: map[string]any{"cidr": fmt.Sprintf("198.51.%d.0/24", n), "type": "IPv4"}}
		g.Graph.Assets[rec] = graph.Asset{ID: rec, Type: "IPNetRecord", Key: rec}
		g.Link(id, "cloud", "provider")
		g.Link(id, rec, "registration")
		g.Link(rec, "cr-proxy", "registrant_contact")
	}
	got, err := FindOperatorParents(context.Background(), g.Graph)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("parents = %+v, want none", got)
	}
}
