// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ai

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v6/internal/lens"
)

// valueGraph adds value searches to the campus fixture, over stored TXT
// records (evidence) and asset content.
type valueGraph struct{ graphtest.VendorGraph }

func (g valueGraph) FindByTagValue(_ context.Context, assetType, name, value string, contains bool,
	limit int) ([]graph.Asset, bool, error) {
	var out []graph.Asset
	for id, evs := range g.EvidenceByID {
		a, ok := g.Assets[id]
		if !ok || a.Type != assetType {
			continue
		}
		for _, e := range evs {
			p, _ := e.Property.(map[string]any)
			data, _ := p["data"].(string)
			if data == "" {
				data, _ = p["property_value"].(string)
			}
			if p["property_name"] != name {
				continue
			}
			if (!contains && data == value) || (contains && strings.Contains(strings.ToLower(data),
				strings.ToLower(value))) {
				out = append(out, a)
				break
			}
		}
	}

	slices.SortFunc(out, func(a, b graph.Asset) int { return strings.Compare(a.ID, b.ID) })
	if limit > 0 && len(out) > limit {
		return out[:limit], true, nil
	}

	return out, false, nil
}

func (g valueGraph) FindByAttribute(_ context.Context, assetType, key, value string, contains bool,
	limit int) ([]graph.Asset, bool, error) {
	var out []graph.Asset
	for _, a := range g.Assets {
		if a.Type != assetType {
			continue
		}

		text := graph.ContentString(a, key)
		if !contains && text == value {
			out = append(out, a)
		} else if contains {
			data, _ := json.Marshal(lens.ContentValue(a, key))
			if strings.Contains(strings.ToLower(string(data)), strings.ToLower(value)) {
				out = append(out, a)
			}
		}
	}

	slices.SortFunc(out, func(a, b graph.Asset) int { return strings.Compare(a.ID, b.ID) })
	if limit > 0 && len(out) > limit {
		return out[:limit], true, nil
	}

	return out, false, nil
}

// signalsFixture extends the campus with evidence for each value signal:
//   - owasp-arts.org shares OWASP's site verification token and
//     includes OWASP's SPF;
//   - owasp-news.org sends DMARC reports to owasp.org;
//   - owasp-portal.net has a certificate with the key and private issuer
//     of OWASP's certificate;
//   - hamco.org uses OWASP's name server.
func signalsFixture() valueGraph {
	g := valueGraph{graphtest.CampusGapsFixture()}
	g.EvidenceByID = map[string][]graph.Evidence{}
	add := func(id, typ, key string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: key, Content: content}
	}
	named := func(id, typ, name string) { add(id, typ, name, map[string]any{"name": name}) }
	link := func(from, label, to, rt string, content any) {
		g.Links = append(g.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to, Label: label,
			Type: rt, Content: content})
	}
	registered := func(domain string) {
		named(domain, "FQDN", domain)
		add("dr-"+domain, "DomainRecord", domain, map[string]any{"domain": domain})
		add("cr-"+domain, "ContactRecord", "https://rdap.example/"+domain, nil)
		link(domain, "registration", "dr-"+domain, "SimpleRelation", nil)
		link("dr-"+domain, "registrant_contact", "cr-"+domain, "SimpleRelation", nil)
	}

	g.EvidenceByID["owasp.org"] = []graph.Evidence{graphtest.TXTRecord("google-site-verification=owasp-token"),
		graphtest.TXTRecord("v=spf1 include:_spf.google.com ~all")}

	registered("owasp-arts.org")
	g.EvidenceByID["owasp-arts.org"] = []graph.Evidence{graphtest.TXTRecord("google-site-verification=owasp-token"),
		graphtest.TXTRecord("v=spf1 include:_spf.owasp.org ~all")}

	registered("owasp-news.org")
	named("_dmarc.owasp-news.org", "FQDN", "_dmarc.owasp-news.org")
	link("owasp-news.org", "node", "_dmarc.owasp-news.org", "SimpleRelation", nil)
	g.EvidenceByID["_dmarc.owasp-news.org"] = []graph.Evidence{graphtest.TXTRecord("v=DMARC1; p=none; rua=mailto:dmarc@owasp.org")}

	// A look-alike that only contains the name never counts.
	registered("notowasp.org.example")
	g.EvidenceByID["notowasp.org.example"] = []graph.Evidence{graphtest.TXTRecord("v=spf1 include:mail.notowasp.org ~all")}

	g.Assets["cert"] = graph.Asset{ID: "cert", Type: "TLSCertificate", Key: "1234", Content: map[string]any{
		"serial_number": "1234", "subject_key_id": "aa:bb", "authority_key_id": "ca:01",
		"issuer_common_name": "OWASP Internal CA"}}
	link("cert", "common_name", "www.owasp.org", "SimpleRelation", nil)
	// OWASP's issuing CA and its root: a private chain.
	add("ca-int", "TLSCertificate", "ca-int", map[string]any{"serial_number": "ca-int",
		"subject_common_name": "OWASP Internal CA", "issuer_common_name": "OWASP Root CA", "is_ca": true})
	add("ca-root", "TLSCertificate", "ca-root", map[string]any{"serial_number": "ca-root",
		"subject_common_name": "OWASP Root CA", "issuer_common_name": "OWASP Root CA", "is_ca": true})
	link("cert", "issuing_certificate", "ca-int", "SimpleRelation", nil)
	link("ca-int", "issuing_certificate", "ca-root", "SimpleRelation", nil)
	add("cert-portal", "TLSCertificate", "5678", map[string]any{"serial_number": "5678", "subject_key_id": "aa:bb",
		"authority_key_id": "ca:01", "issuer_common_name": "OWASP Internal CA"})
	registered("owasp-portal.net")
	link("cert-portal", "common_name", "owasp-portal.net", "SimpleRelation", nil)

	link("owasp.org", "node", "ns1.owasp.org", "SimpleRelation", nil)
	registered("hamco.org")
	link("dr-hamco.org", "name_server", "ns1.owasp.org", "SimpleRelation", nil)
	link("hamco.org", "dns_record", "ns1.owasp.org", "BasicDNSRelation",
		map[string]any{"header": map[string]any{"rr_type": lens.RRTypeNS}})
	return g
}

func signalsReport(t *testing.T, g graph.Graph) lens.OwnershipGapReport {
	t.Helper()

	r, err := lens.SearchOwnershipGaps(context.Background(), g, graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}, graph.Asset{ID: "owasp",
		Type: "Organization", Key: "OWASP Foundation", Content: map[string]any{"name": "OWASP Foundation"}})
	if err != nil {
		t.Fatal(err)
	}

	return r
}

// candidateByID finds a candidate by asset ID; a domain record and its
// name share a label.
func candidateByID(r lens.OwnershipGapReport, id string) *lens.GapCandidate {
	for i, c := range r.Candidates {
		if c.AssetID == id {
			return &r.Candidates[i]
		}
	}

	return nil
}

func signalIDs(c *lens.GapCandidate) []string {
	var out []string
	for _, s := range c.Signals {
		if !slices.Contains(out, s.Signal) {
			out = append(out, s.Signal)
		}
	}

	slices.Sort(out)
	return out
}
