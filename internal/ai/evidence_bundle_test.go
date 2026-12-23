// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ai

import (
	"context"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// goodVendorNarrative cites the owasp.org vendor bundle correctly.
const goodVendorNarrative = "owasp.org receives mail through mx1.pphosted.com and uses pdns1.ultradns.net as a " +
	"name server [E1, E2]. www.owasp.org resolves to 151.101.1.1, which AutonomousSystem 54113 announces and " +
	"whose registration names FASTLY [E3, E4, E5, E6]. Its certificate was issued by DigiCert Inc [E7, E8, E9]. " +
	"The domain's registrar contact belongs to EDUCAUSE [E10, E11]."

func vendorBundle(t *testing.T) (Investigation, review.EvidenceBundle) {
	t.Helper()

	inv, err := vendorAgent(nil).AskQuery(context.Background(),
		thirdPartyQuery("", PlanSubject{Type: "FQDN", Field: "name", Value: "owasp.org"}, SourceCaller),
		AdaptiveOptions{})
	if err != nil {
		t.Fatal(err)
	}

	return inv, BuildEvidenceBundle(inv, narrativeMaxItems)
}

func TestVendorAnswersCarryWitnessEdges(t *testing.T) {
	_, b := vendorBundle(t)
	text := b.String()
	for _, want := range []string{
		"FQDN www.owasp.org --dns_record--> IPAddress 151.101.1.1",
		"AutonomousSystem 54113 --announces--> Netblock 151.101.0.0/16",
		"ContactRecord https://crt.example/issuer --organization--> Organization DigiCert Inc",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("bundle lacks %q:\n%s", want, text)
		}
	}
}

func TestVerifyCitationsAcceptsGroundedProse(t *testing.T) {
	_, b := vendorBundle(t)
	if problems := VerifyCitations(goodVendorNarrative, b); len(problems) != 0 {
		t.Fatalf("grounded prose rejected: %v", problems)
	}
}

// Organization names outside the evidence cannot be recognized in free
// text ("Cloudflare" below passes); hostnames and IP addresses can.
func TestVerifyCitationsRejectsUngroundedProse(t *testing.T) {
	_, b := vendorBundle(t)
	for text, want := range map[string]string{
		"owasp.org uses several vendors.":                         "has no citation",
		"owasp.org uses FASTLY [E99].":                            "E99, which is not in the evidence",
		"www.owasp.org is hosted by FASTLY [E3].":                 "names FASTLY but none of its citations",
		"Cloudflare hosts owasp.org [E1]. It is fast [E1].":       "",
		"www.cloudflare.com hosts owasp.org [E1].":                "names www.cloudflare.com, which is not in",
		"owasp.org also resolves to 192.0.2.9 [E1].":              "names 192.0.2.9, which is not in",
		"www.owasp.org resolves to 151.101.1.1. [E3] It is [E4].": "",
		// each name is in a cited item, but nothing cited ties them
		"mx1.pphosted.com serves 151.101.1.1 [E1, E3].": "no cited item ties it",
	} {
		problems := strings.Join(VerifyCitations(text, b), "; ")
		if want == "" && problems != "" {
			t.Errorf("%q: unexpected problems %s", text, problems)
		}
		if want != "" && !strings.Contains(problems, want) {
			t.Errorf("%q: problems %q, want %q", text, problems, want)
		}
	}
}

// "www.owasp.org" must not also count as a mention of "owasp.org".
func TestVerifyCitationsMatchesLongestName(t *testing.T) {
	_, b := vendorBundle(t)
	if problems := VerifyCitations("www.owasp.org resolves to 151.101.1.1 [E3].", b); len(problems) != 0 {
		t.Fatalf("problems: %v", problems)
	}
}

func TestNarrateRetriesThenVerifies(t *testing.T) {
	inv, _ := vendorBundle(t)
	model := &plannerModel{replies: []string{"owasp.org uses FASTLY.", goodVendorNarrative}}

	n, err := Agent{Model: model}.Narrate(context.Background(), "Which vendors does owasp.org use?", inv)
	if err != nil {
		t.Fatal(err)
	}
	if !n.Verified || n.Attempts != 2 || len(n.Cited) != 11 {
		t.Fatalf("narrative = %+v, want verified on the second attempt citing 11 items", n)
	}
	if text := NarrativeText(n); !strings.Contains(text, "Evidence:\n  E1: FQDN owasp.org --dns_record-->") {
		t.Errorf("rendered narrative lacks its evidence:\n%s", text)
	}
}

func TestNarrateRejectsAfterRetry(t *testing.T) {
	inv, _ := vendorBundle(t)
	model := &plannerModel{replies: []string{"Cloudflare hosts everything for owasp.org."}}

	n, err := Agent{Model: model}.Narrate(context.Background(), "Which vendors does owasp.org use?", inv)
	if err != nil {
		t.Fatal(err)
	}
	if n.Verified || n.Text != "" || len(n.Rejected) == 0 || NarrativeText(n) != "" {
		t.Fatalf("unverified narrative was accepted: %+v", n)
	}
}

func TestTableRowsCarryWitnessEdges(t *testing.T) {
	g, cat := graphtest.CampusWeb()
	q := Query{Version: QueryVersion, Subject: PlanSubject{Type: "Organization", Name: "OWASP Foundation"},
		Traversal: TraversalExplore, TargetTypes: []string{"URL"}, Direction: "both", Purpose: "connected",
		Lens: lens.LensTable, Columns: []lens.TableColumn{{Type: "IPAddress"}, {Type: "Organization", Role: lens.ColumnController}},
		Source: SourceCaller}

	inv, err := Agent{Runner: ToolRunner{Graph: g, Catalog: cat, Limits: graph.DefaultLimits()}}.AskQuery(
		context.Background(), q, AdaptiveOptions{})
	if err != nil {
		t.Fatal(err)
	}

	r := inv.TableReport
	if len(r.Witness) != len(r.Rows) {
		t.Fatalf("%d witness lists for %d rows", len(r.Witness), len(r.Rows))
	}

	www := ""
	for i, row := range r.Rows {
		if row[0] == "https://www.owasp.org" {
			for _, e := range r.Witness[i] {
				www += e.From + " --" + e.Label + "--> " + e.To + "\n"
			}
		}
	}
	for _, want := range []string{"OWASP Foundation --website--> https://www.owasp.org",
		"www.owasp.org --dns_record--> 151.101.1.1", "54113 --registration--> FASTLY"} {
		if !strings.Contains(www, want) {
			t.Errorf("www row witness lacks %q:\n%s", want, www)
		}
	}
}

// Live eval: Qwen wrote "owasp.org relies on ..." citing items about
// www.owasp.org. The subject comes from the question, so naming it is
// grounded; other assets still need a citation that mentions them.
func TestVerifyCitationsAllowsNamingTheSubject(t *testing.T) {
	_, b := vendorBundle(t)
	if len(b.Subjects) == 0 || b.Subjects[0] != "owasp.org" {
		t.Fatalf("subjects = %v, want owasp.org first", b.Subjects)
	}

	text := "owasp.org depends on FASTLY, which announces the network behind www.owasp.org [E3, E4, E5, E6]."
	if problems := VerifyCitations(text, b); len(problems) != 0 {
		t.Fatalf("naming the subject was rejected: %v", problems)
	}

	text = "owasp.org depends on FASTLY [E1]."
	if problems := strings.Join(VerifyCitations(text, b), "; "); !strings.Contains(problems, "names FASTLY") {
		t.Errorf("a vendor without a supporting citation passed: %q", problems)
	}
	if problems := VerifyCitations("owasp.org uses several providers.", b); len(problems) == 0 {
		t.Error("an uncited sentence about the subject passed")
	}
}

// witnessedReport is a lens report that names the edges it rests on.
type witnessedReport struct{ edges []graph.WitnessEdge }

func (witnessedReport) Text() string                     { return "" }
func (witnessedReport) Facts() []string                  { return nil }
func (witnessedReport) Partial() (bool, string)          { return false, "" }
func (r witnessedReport) Witnesses() []graph.WitnessEdge { return r.edges }
func (witnessedReport) SubjectNames() []string           { return []string{"acme.example"} }

// A lens report that names its edges is cited by them, and its subject may
// be named without a citation.
func TestLensReportsAreCited(t *testing.T) {
	edge := graph.WitnessEdge{EdgeID: "p1", Label: "port", Detail: "5984/tcp", FromID: "h", FromType: "FQDN",
		From: "www.acme.example", ToID: "s", ToType: "Service", To: "www.acme.example:5984"}
	b := BuildEvidenceBundle(Investigation{LensReport: witnessedReport{edges: []graph.WitnessEdge{edge, edge}}}, 10)
	if len(b.Items) != 1 || b.Items[0].ID != "E1" || b.Items[0].Label != "port" {
		t.Fatalf("items: %+v", b.Items)
	}
	if problems := VerifyCitations("acme.example answers on www.acme.example port 5984 [E1].", b); len(problems) != 0 {
		t.Errorf("a cited answer: %v", problems)
	}
}

// Vendors' edges more than a bundle holds are taken a round of each vendor
// at a time, so every vendor the bundle reaches is witnessed; fewer are
// kept together, each vendor's in order.
func TestVendorWitnessCoversEveryVendor(t *testing.T) {
	edge := func(id string) graph.WitnessEdge { return graph.WitnessEdge{EdgeID: id} }
	vendors := []lens.VendorUse{
		{Witness: []graph.WitnessEdge{edge("a1"), edge("a2"), edge("a3")}},
		{Witness: []graph.WitnessEdge{edge("b1"), edge("b2")}},
		{Witness: []graph.WitnessEdge{edge("c1")}},
	}
	ids := func(w []graph.WitnessEdge) string {
		var out []string
		for _, e := range w {
			out = append(out, e.EdgeID)
		}
		return strings.Join(out, ",")
	}
	if got := ids(vendorWitness(vendors, 10)); got != "a1,a2,a3,b1,b2,c1" {
		t.Errorf("within the limit: %s", got)
	}
	if got := ids(vendorWitness(vendors, 3)); got != "a1,b1,c1,a2,b2,a3" {
		t.Errorf("over the limit: %s", got)
	}
}

// A host is in an item that names one of its URLs or Services; a CVE must
// be in the items cited for it; and a sentence that names only the subject
// is said not to have been checked.
func TestVerifyCitationsHostsAndCVEs(t *testing.T) {
	item := func(id, from, label, to string) review.EvidenceItem {
		return review.EvidenceItem{ID: id, WitnessEdge: graph.WitnessEdge{From: from, Label: label, To: to}}
	}
	b := review.EvidenceBundle{Subjects: []string{"owasp.org"}, Items: []review.EvidenceItem{
		item("E1", "https://vpn.owasp.org/login", "service", "Example Gateway"),
		item("E2", "vpn.owasp.org", "dns_record", "192.0.2.7"),
		item("E3", "www.owasp.org:tcp:443", "product_used", "nginx 1.18.0"),
		item("E4", "nginx 1.18.0", "vulnerability", "CVE-2021-23017"),
	}}
	for text, want := range map[string]string{
		"vpn.owasp.org runs Example Gateway [E1].":           "",
		"www.owasp.org runs nginx 1.18.0 [E3].":              "",
		"vpn.owasp.org runs nginx 1.18.0 [E3].":              "names vpn.owasp.org but none",
		"nginx 1.18.0 has CVE-2021-23017 [E4].":              "",
		"owasp.org is exposed to CVE-2021-23017 [E1].":       "names CVE-2021-23017 but none",
		"owasp.org runs known exploited software [E2].":      "",
		"www.owasp.org runs nginx 1.18.0 on 192.0.2.7 [E3].": "names 192.0.2.7 but none",
	} {
		problems := strings.Join(VerifyCitations(text, b), "; ")
		if (want == "") != (problems == "") || !strings.Contains(problems, want) {
			t.Errorf("%q: problems %q, want %q", text, problems, want)
		}
	}

	text := "owasp.org runs known exploited software [E2]. www.owasp.org runs nginx 1.18.0 [E3]."
	if got := NotChecked(text, b); len(got) != 1 || !strings.Contains(got[0], "sentence 1") {
		t.Errorf("not checked = %v, want the first sentence", got)
	}
}

// Prose may cite several investigations, each item by its investigation's
// place, and a computed item says it is no stored relation.
func TestVerifyCitationsOverSeveralInvestigations(t *testing.T) {
	item := func(id, from, label, to string) review.EvidenceItem {
		return review.EvidenceItem{ID: id, WitnessEdge: graph.WitnessEdge{From: from, Label: label, To: to}}
	}
	b := MergeBundles([]review.EvidenceBundle{
		{Subjects: []string{"owasp.org"}, Items: []review.EvidenceItem{item("E1", "www.owasp.org", "dns_record", "192.0.2.7")}},
		{Subjects: []string{"owasp.org"}, Items: []review.EvidenceItem{item("E1", "mail.owasp.org", "dns_record", "192.0.2.8")}},
	})
	if len(b.Subjects) != 1 || len(b.Items) != 2 {
		t.Fatalf("merged = %+v", b)
	}
	good := "www.owasp.org is at 192.0.2.7 [1:E1]. mail.owasp.org is at 192.0.2.8. [2:E1] owasp.org has both [1:E1, 2:E1]."
	if problems := VerifyCitations(good, b); len(problems) != 0 {
		t.Errorf("problems: %v", problems)
	}
	for text, want := range map[string]string{
		"mail.owasp.org is at 192.0.2.8 [1:E1].": "none of its citations",
		"mail.owasp.org is at 192.0.2.8 [E1].":   "cites E1, which is not in the evidence",
	} {
		if problems := strings.Join(VerifyCitations(text, b), "; "); !strings.Contains(problems, want) {
			t.Errorf("%q: problems %q, want %q", text, problems, want)
		}
	}
	if got := CitedItems(good, b); len(got) != 2 {
		t.Errorf("cited = %+v", got)
	}

	computed := item("E1", "nginx 1.18.0", "affected_by", "CVE-2021-23017")
	computed.RelationType = graph.ComputedRelation
	if !strings.Contains(computed.Line(), "not a stored relation") || strings.Contains(b.Items[0].Line(), "computed") {
		t.Errorf("lines: %s / %s", computed.Line(), b.Items[0].Line())
	}
}
