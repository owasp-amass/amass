// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

func orgUnitsGraph() graphtest.FakeGraph {
	g := graphtest.FakeGraph{Assets: map[string]graph.Asset{}}
	org := func(id, name string) {
		g.Assets[id] = graph.Asset{ID: id, Type: "Organization", Key: name + ":1",
			Content: map[string]any{"name": name}}
	}
	loc := func(id, addr, zip string) {
		g.Assets[id] = graph.Asset{ID: id, Type: "StreetAddress", Key: addr,
			Content: map[string]any{"address": addr, "postal_code": zip}}
	}
	at := func(o, l string) {
		g.Links = append(g.Links, graph.Relation{ID: "a" + o + l, FromID: o, ToID: l,
			Label: "hq_address", Type: "SimpleRelation"})
	}
	unitOf := func(parent, child string) {
		g.Links = append(g.Links, graph.Relation{ID: "u" + parent + child, FromID: parent, ToID: child,
			Label: "org_unit", Type: "SimpleRelation"})
	}

	// A system and a campus that share a postal address: name hierarchy
	// (acronym) + a strong shared link -> proposed.
	org("sys", "State University of New York")
	org("campus", "SUNY Polytechnic Institute")
	loc("loc1", "257 Fuller Rd, Albany NY", "12203")
	at("sys", "loc1")
	at("campus", "loc1")

	// Two unrelated organizations at the same address, no name hierarchy -> not
	// proposed (a shared address alone is not enough).
	org("alpha", "Alpha Corp")
	org("beta", "Beta Inc")
	loc("loc2", "1 Industrial Way, Rome NY", "13440")
	at("alpha", "loc2")
	at("beta", "loc2")

	// A parent/unit pair already linked by org_unit -> never re-proposed.
	org("globex", "Globex")
	org("globexlabs", "Globex Labs")
	loc("loc3", "5 Research Pkwy, Utica NY", "13502")
	at("globex", "loc3")
	at("globexlabs", "loc3")
	unitOf("globex", "globexlabs")

	return g
}

func TestFindOrgUnitsProposesSystemCampus(t *testing.T) {
	g := orgUnitsGraph()

	r, err := FindOrgUnits(context.Background(), g)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Candidates) != 1 {
		t.Fatalf("candidates = %+v, want exactly the sys->campus org_unit", r.Candidates)
	}

	c := r.Candidates[0]
	if c.FromID != "sys" || c.ToID != "campus" || c.Label != "org_unit" {
		t.Errorf("candidate = %s --%s--> %s, want sys --org_unit--> campus", c.FromID, c.Label, c.ToID)
	}
	if len(c.Signals) < 2 || len(c.Witness) != 2 || c.Confidence != orgUnitConfidence {
		t.Errorf("signals/witness/confidence not attached: %+v", c)
	}
}

func TestFindOrgUnitsRejectsNoHierarchyAndAlreadyLinked(t *testing.T) {
	g := orgUnitsGraph()
	r, _ := FindOrgUnits(context.Background(), g)

	for _, c := range r.Candidates {
		switch {
		case c.FromID == "alpha" || c.ToID == "alpha" || c.FromID == "beta" || c.ToID == "beta":
			t.Errorf("a shared address with no name hierarchy was proposed: %+v", c)
		case c.FromID == "globex" || c.ToID == "globex" || c.FromID == "globexlabs" || c.ToID == "globexlabs":
			t.Errorf("an already-linked org_unit pair was re-proposed: %+v", c)
		}
	}
}

// A current document stating one organization is a unit of another stands
// in for a name hierarchy: with a shared address, the pair is proposed.
func TestFindOrgUnitsFromDocuments(t *testing.T) {
	g := valueDocGraph{graphtest.VendorGraph{PlannedGraph: graphtest.PlannedGraph{FakeGraph: orgUnitsGraph()}}}
	g.EvidenceByID = map[string][]graph.Evidence{}
	g.Assets["f-report"] = graph.Asset{ID: "f-report", Type: "File", Key: "https://www.owasp.org/report.pdf",
		Content: map[string]any{"url": "https://www.owasp.org/report.pdf"}}
	g.EvidenceByID["f-report"] = []graph.Evidence{graphtest.SimpleProp(propDocStatement,
		`{"kind":"relation","subject":"Beta Inc","subject_type":"Organization","predicate":"unit_of",`+
			`"object":"Alpha  Corp","object_type":"Organization","sha256":"v1"}`)}

	r, err := FindOrgUnits(context.Background(), g)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, c := range r.Candidates {
		if c.FromID == "alpha" && c.ToID == "beta" {
			found = len(c.Signals) == 2 && strings.Contains(c.Signals[0], "a document states")
		}
	}
	if !found || len(r.Candidates) != 2 {
		t.Errorf("candidates %+v, want sys->campus and alpha->beta on the document", r.Candidates)
	}
}

// A name hierarchy with no shared address or identifier is proposed, at the
// lower confidence, when a host of the parent's domain names a host of the
// unit's (a CNAME here); a unit whose domain the parent's hosts never name is
// not.
func TestFindOrgUnitsFromDomainLinks(t *testing.T) {
	g := graphtest.FakeGraph{Assets: map[string]graph.Asset{}}
	asset := func(id, typ string, content map[string]any) {
		g.Assets[id] = graph.Asset{ID: id, Type: typ, Key: id, Content: content}
	}
	link := func(from, to, label string) {
		g.Links = append(g.Links, graph.Relation{ID: label + from + to, FromID: from, ToID: to,
			Label: label, Type: "SimpleRelation"})
	}
	// org registers domain: org <-organization- contact <-registrant_contact-
	// record <-registration- apex
	registers := func(org, name, domain string) {
		asset(org, "Organization", map[string]any{"name": name})
		asset("cr-"+org, "ContactRecord", map[string]any{})
		asset("dr-"+org, "DomainRecord", map[string]any{"domain": domain})
		asset(domain, "FQDN", map[string]any{"name": domain})
		link("cr-"+org, org, "organization")
		link("dr-"+org, "cr-"+org, "registrant_contact")
		link(domain, "dr-"+org, "registration")
	}
	registers("acme", "Acme", "acme.example")
	registers("robotics", "Acme Robotics", "acmerobotics.example")
	registers("foods", "Acme Foods", "acmefoods.example")

	asset("www.acme.example", "FQDN", map[string]any{"name": "www.acme.example"})
	asset("robots.acmerobotics.example", "FQDN", map[string]any{"name": "robots.acmerobotics.example"})
	link("acme.example", "www.acme.example", "node")
	link("www.acme.example", "robots.acmerobotics.example", "dns_record")

	r, err := FindOrgUnits(context.Background(), g)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Candidates) != 1 {
		t.Fatalf("candidates = %+v", r.Candidates)
	}
	c := r.Candidates[0]
	if c.FromID != "acme" || c.ToID != "robotics" || c.Confidence != orgUnitDomainConfidence ||
		len(c.Witness) != 1 || !strings.Contains(strings.Join(c.Signals, "; "), "robots.acmerobotics.example") {
		t.Errorf("candidate = %+v", c)
	}
}
