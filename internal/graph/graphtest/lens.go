// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graphtest

import (
	"context"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/graph"
	oam "github.com/owasp-amass/open-asset-model"
)

// VendorCatalog is the model's relationships and their meanings, with
// selectors, so the lenses are tested against what the model says.
type VendorCatalog struct{ PlanCatalog }

func (VendorCatalog) Attribution(src, label, rt, dst string) (string, bool) {
	m, ok := graph.ModelMeaning(src, label, rt, dst)
	return m.Attribution, ok
}

func (VendorCatalog) Meaning(src, label, rt, dst string) (graph.RelationMeaning, bool) {
	return graph.ModelMeaning(src, label, rt, dst)
}

// Relations returns every relationship of the model.
func (VendorCatalog) Relations() []graph.RelationshipSchema {
	all := oam.RelationshipMeanings()
	out := make([]graph.RelationshipSchema, 0, len(all))
	for _, m := range all {
		out = append(out, graph.RelationshipSchema{SourceType: string(m.Source), Label: m.Label,
			RelationType: string(m.RelationType), DestinationType: string(m.Destination)})
	}

	return out
}

// VendorGraph resolves OWASP Foundation and owasp.org.
type VendorGraph struct{ PlannedGraph }

func (g VendorGraph) ResolveOrganizations(_ context.Context, q graph.OrganizationQuery, _ int) (graph.OrganizationResolution, error) {
	result := graph.OrganizationResolution{Query: q, Status: "not_found", Candidates: []graph.OrganizationCandidate{}}
	if strings.EqualFold(q.Name, "OWASP Foundation") {
		result.Status = "matched"
		result.Candidates = []graph.OrganizationCandidate{{Asset: g.Assets["owasp"]}}
	}

	return result, nil
}

// VendorFixture models a university: its registrant contact ties the
// organization to owasp.org and its own netblock. Outside parties are a
// registrar, a DNS host, a mail provider (MX), a CDN network and a
// certificate authority. A person shared with another college's contact
// must not pull that college into the footprint.
func VendorFixture() VendorGraph {
	g := FakeGraph{Assets: map[string]graph.Asset{}}
	add := func(id, typ, key string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: key, Content: content}
	}
	link := func(from, label, to, rt string) {
		rel := graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to, Label: label, Type: rt}
		if label == "dns_record" {
			// Stored DNS records carry their RR type, as real records do.
			rr := 1 // A, an address record, by default
			switch {
			case rt == "PrefDNSRelation":
				rr = 15 // MX
			case rt == "SRVDNSRelation":
				rr = 33 // SRV
			case rt == "BasicDNSRelation" && g.Assets[to].Type == "FQDN":
				rr = 5 // CNAME: a record naming another name
			}
			rel.Content = map[string]any{"header": map[string]any{"rr_type": rr}}
		}
		g.Links = append(g.Links, rel)
	}
	named := func(id, typ, name string) { add(id, typ, name, map[string]any{"name": name}) }

	named("owasp", "Organization", "OWASP Foundation")
	named("educause", "Organization", "EDUCAUSE")
	named("digicert", "Organization", "DigiCert Inc")
	named("utica", "Organization", "Utica University")
	add("cr-owasp", "ContactRecord", "https://rdap.example/owasp", nil)
	add("cr-educause", "ContactRecord", "https://whois.educause.edu/registrar", nil)
	add("cr-digicert", "ContactRecord", "https://crt.example/issuer", nil)
	add("cr-utica", "ContactRecord", "https://rdap.example/utica", nil)
	add("person", "Person", "Shared Person", map[string]any{"full_name": "Shared Person"})
	add("dr", "DomainRecord", "owasp.org", map[string]any{"domain": "owasp.org"})
	add("dr-utica", "DomainRecord", "utica.edu", map[string]any{"domain": "utica.edu"})
	for _, n := range []string{"owasp.org", "www.owasp.org", "portal.owasp.org", "ns1.owasp.org",
		"pdns1.ultradns.net", "mx1.pphosted.com", "utica.edu", "www.utica.edu", "x.cloudflare.com"} {
		named(n, "FQDN", n)
	}

	add("nb-own", "Netblock", "203.0.113.0/24", map[string]any{"cidr": "203.0.113.0/24"})
	add("ipnet-own", "IPNetRecord", "203.0.113.0/24", map[string]any{"name": "OWASP-FDN"})
	add("ip-own", "IPAddress", "203.0.113.11", map[string]any{"address": "203.0.113.11"})
	add("nb-cdn", "Netblock", "151.101.0.0/16", map[string]any{"cidr": "151.101.0.0/16"})
	add("as-cdn", "AutonomousSystem", "54113", map[string]any{"number": 54113})
	add("autnum-cdn", "AutnumRecord", "AS54113", map[string]any{"handle": "AS54113", "name": "FASTLY"})
	add("ip-cdn", "IPAddress", "151.101.1.1", map[string]any{"address": "151.101.1.1"})
	add("cert", "TLSCertificate", "1234", map[string]any{"serial_number": "1234"})
	add("as-own", "AutonomousSystem", "64500", map[string]any{"number": 64500})
	add("autnum-own", "AutnumRecord", "AS64500", map[string]any{"handle": "AS64500", "name": "OWASP-FOUNDATION"})

	link("cr-owasp", "organization", "owasp", "SimpleRelation")
	link("cr-owasp", "person", "person", "SimpleRelation")
	link("dr", "registrant_contact", "cr-owasp", "SimpleRelation")
	link("dr", "registrar_contact", "cr-educause", "SimpleRelation")
	link("cr-educause", "organization", "educause", "SimpleRelation")
	link("dr", "name_server", "ns1.owasp.org", "SimpleRelation")
	link("dr", "name_server", "pdns1.ultradns.net", "SimpleRelation")
	link("owasp.org", "registration", "dr", "SimpleRelation")
	link("owasp.org", "node", "www.owasp.org", "SimpleRelation")
	link("owasp.org", "node", "portal.owasp.org", "SimpleRelation")
	link("owasp.org", "dns_record", "mx1.pphosted.com", "PrefDNSRelation")
	link("www.owasp.org", "dns_record", "ip-cdn", "BasicDNSRelation")
	link("portal.owasp.org", "dns_record", "ip-own", "BasicDNSRelation")
	link("nb-own", "registration", "ipnet-own", "SimpleRelation")
	link("ipnet-own", "registrant_contact", "cr-owasp", "SimpleRelation")
	link("nb-own", "contains", "ip-own", "SimpleRelation")
	link("nb-cdn", "contains", "ip-cdn", "SimpleRelation")
	link("as-own", "announces", "nb-own", "SimpleRelation")
	link("as-own", "registration", "autnum-own", "SimpleRelation")
	link("autnum-own", "registrant_contact", "cr-owasp", "SimpleRelation")
	link("as-cdn", "announces", "nb-cdn", "SimpleRelation")
	link("as-cdn", "registration", "autnum-cdn", "SimpleRelation")
	link("cert", "san_dns_name", "www.owasp.org", "SimpleRelation")
	link("cert", "issuer_contact", "cr-digicert", "SimpleRelation")
	link("cr-digicert", "organization", "digicert", "SimpleRelation")

	// Utica University shares a person with OWASP's contact and uses its
	// own CDN; none of it belongs to OWASP.
	link("cr-utica", "organization", "utica", "SimpleRelation")
	link("cr-utica", "person", "person", "SimpleRelation")
	link("dr-utica", "registrant_contact", "cr-utica", "SimpleRelation")
	link("utica.edu", "registration", "dr-utica", "SimpleRelation")
	link("utica.edu", "node", "www.utica.edu", "SimpleRelation")
	link("www.utica.edu", "dns_record", "x.cloudflare.com", "BasicDNSRelation")

	return VendorGraph{PlannedGraph{FakeGraph: g}}
}
