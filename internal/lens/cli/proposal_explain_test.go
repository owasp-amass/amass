// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// explainedJournal holds one pending proposal of every kind a person
// decides, by ID.
func explainedJournal(t *testing.T) (*review.Journal, map[string]string) {
	t.Helper()
	j := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	ids := map[string]string{"ownership": "own-1", "merge": "dup-1", "identity": "idc-1", "person_named": "pno-1",
		"org_named": "ono-1", "relation": "org_unit-1", "account": "acct-1", "scope_expansion": "hdom-1"}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := j.SubmitOwnership([]review.OwnershipProposal{{ID: "own-1", Owner: "acme", OwnerID: "1", Asset: "acme.example",
		AssetID: "2", AssetType: "FQDN", Edge: lens.ProposedEdge{FromID: "1", ToID: "2", Label: "ownership"}, Score: 0.7,
		Decision: lens.GapReview, Signals: []string{"raw phrase"}, SignalIDs: []string{"dkim-key-reuse"},
		Gains: []string{"www.acme.example"}}})
	check(err)
	_, err = j.SubmitDuplicates([]review.DuplicateProposal{
		{ID: "dup-1", Survivor: "Acme", SurvivorID: "1", Duplicate: "ACME", DuplicateID: "3", Score: 0.85,
			Decision: lens.GapPropose, SignalIDs: []string{"same_brand_name", "shared_location"}},
		{ID: "dup-2", Survivor: "Acme", SurvivorID: "1", Duplicate: "Acme Labs", DuplicateID: "4", Score: 0.5,
			Decision: lens.GapReview}})
	check(err)
	_, err = j.SubmitIdentityConflicts([]lens.IdentityConflict{{ID: "idc-1", Organization: "Acme", OrgID: "1",
		LegalName: "Acme Shipping", Jurisdiction: "NO", Reasons: []string{"the address is in another country"},
		EdgeIDs: []string{"e1"}}})
	check(err)
	_, err = j.SubmitPersonNamed([]lens.PersonNamedOrg{{ID: "pno-1", OrgID: "5", Organization: "Pat Example",
		PersonID: "6", Person: "Pat Example", Domains: []string{"acme.example"}}})
	check(err)
	_, err = j.SubmitOrgNamed([]lens.OrgNamedPerson{{ID: "ono-1", PersonID: "7", Person: "Acme Helpdesk",
		Reasons: []string{"office word"}, Advice: &lens.NameKindAdvice{Model: "name-kind", Kind: "organization",
			Confidence: 90}}})
	check(err)
	_, err = j.SubmitRelations([]review.RelationProposal{{ID: "org_unit-1", Kind: "org_unit", FromID: "1", From: "Acme",
		Label: "organizational_unit", ToID: "8", To: "Acme Library", Confidence: 65, Signals: []string{"a document says so"}}})
	check(err)
	nk := review.NameKindProposalID("9", "person", "Helpdesk")
	ids["name_kind"] = nk
	_, err = j.SubmitNameKinds([]review.NameKindProposal{
		{ID: nk, RecordID: "9", RecordType: "ContactRecord", Label: "person", Name: "Helpdesk"},
		{ID: review.NameKindProposalID("10", "person", "Helpdesk"), RecordID: "10", RecordType: "ContactRecord",
			Label: "person", Name: "Helpdesk"}})
	check(err)
	_, err = j.SubmitAccounts([]review.AccountProposal{{ID: "acct-1", Owner: "acme", OwnerID: "1", Platform: "github",
		Handle: "acme-labs", EvidenceURL: "https://acme.example/about", Confidence: 60, Status: review.ProposalPending}})
	check(err)
	check(j.RecordScopeExpansion(review.ScopeExpansion{ID: "hdom-1", OrgID: "1", Org: "acme", Asset: "vendor.example",
		Confidence: 55, Signals: []string{"allowed origin", review.BenchedSignalPrefix + "its registration has expired"},
		SignalIDs: []string{"allowed-origin"}, Status: review.ProposalPending,
		Advice: &review.ScopeAdvice{Model: "model example-model", Decision: review.ScopeAdviceReject, Confidence: 70,
			Reason: "Partners get it too."}}))
	return j, ids
}

// jargon is what a person deciding should not have to know.
var jargon = []string{"FQDN", "Netblock", "signal", "--", "scope", "edge", "entity", "journal", "confidence", "_"}

// Every kind of proposal is explained in plain words, with what approving
// and rejecting it do.
func TestEveryProposalIsExplained(t *testing.T) {
	j, ids := explainedJournal(t)
	name := func(id, recorded string) string {
		if id == "1" {
			return "Acme"
		}
		return recorded
	}
	for _, k := range proposalKinds {
		if k.pending[0] == "" {
			continue
		}
		e, err := ExplainProposal(j, ids[k.name], name)
		if err != nil {
			t.Errorf("%s: %v", k.name, err)
			continue
		}
		if e.Means == "" || e.Approve == "" || e.Reject == "" {
			t.Errorf("%s: %+v", k.name, e)
		}
		texts := append([]string{e.Means, e.Approve, e.Reject}, e.Notes...)
		for _, c := range e.Clues {
			texts = append(texts, c.Says, c.Doubt)
		}
		for _, text := range texts {
			for _, word := range jargon {
				if strings.Contains(text, word) {
					t.Errorf("%s says %q: %s", k.name, word, text)
				}
			}
		}
	}
	if _, err := ExplainProposal(j, "own-9", nil); err == nil {
		t.Error("an unknown proposal is explained")
	}
}

func TestExplanations(t *testing.T) {
	j, ids := explainedJournal(t)
	get := func(kind string) Explanation {
		t.Helper()
		e, err := ExplainProposal(j, ids[kind], nil)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}

	// a clue counts as its signal does, and says when it misleads
	e := get("scope_expansion")
	if len(e.Clues) != 2 || e.Clues[0].Strength != lens.StrengthSupporting || e.Clues[0].Doubt == "" ||
		!strings.Contains(e.Clues[0].Says, "acme's website lets pages on vendor.example") ||
		e.Clues[1].Strength != lens.StrengthNegative || !strings.Contains(e.Clues[1].Says, "expired") {
		t.Errorf("clues = %+v", e.Clues)
	}
	if e.Strength.Word != "weak" || e.Strength.Score != 55 {
		t.Errorf("strength = %+v", e.Strength)
	}
	if e.Advice.Says != "would reject this" || e.Advice.Model != "example-model" || e.Advice.Reason == "" {
		t.Errorf("advice = %+v", e.Advice)
	}
	if stored, named := e.Describe(); len(stored) != 0 || named.Name != "vendor.example" {
		t.Errorf("describes %v %+v", stored, named)
	}

	// two records of one name are told apart, and what is merged with them
	// is named
	e = get("merge")
	if !strings.Contains(e.Means, "Acme (record 1)") || !strings.Contains(e.Means, "ACME (record 3)") ||
		e.Strength.Word != "strong" || len(e.Notes) != 1 || !strings.Contains(e.Notes[0], "Acme Labs") {
		t.Errorf("merge = %+v", e)
	}
	if e = get("ownership"); e.Strength.Word != "fair" || !strings.Contains(e.Notes[0], "www.acme.example") {
		t.Errorf("ownership = %+v", e)
	}
	if e = get("name_kind"); len(e.Notes) != 1 || !strings.HasPrefix(e.Notes[0], "1 more record has this name") {
		t.Errorf("name = %+v", e)
	}
	if e = get("org_named"); e.Advice == nil || e.Advice.Says != "answers that it is an organization" {
		t.Errorf("advice = %+v", e.Advice)
	}
}

// Assets an ownership brought are asked about together, by what brought
// them.
func TestExplainOwnershipGains(t *testing.T) {
	j, _ := explainedJournal(t)
	if err := j.RecordScopeExpansion(review.ScopeExpansion{ID: "hdom-2", OrgID: "1", Org: "acme",
		AssetType: review.ScopeGainsType, Asset: "own-1", Ownership: "own-1", Confidence: 70,
		SignalIDs: []string{"dkim-key-reuse"}, Status: review.ProposalPending,
		Gains: []review.ScopeGain{{Type: "IPAddress", Asset: "198.51.100.7"}, {Type: "IPAddress", Asset: "198.51.100.8"}}}); err != nil {
		t.Fatal(err)
	}
	e, err := ExplainProposal(j, "hdom-2", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(e.Means, "acme.example was found to belong to acme, and 2 more assets came with it: 198.51.100.7, ") ||
		len(e.Clues) != 1 || !strings.HasPrefix(e.Clues[0].Says, "acme.example signs its email") {
		t.Errorf("explanation = %+v", e)
	}
}

// Proposals of one organization on the same evidence are asked and
// explained together, and a name found in several records once.
func TestProposalsAskedTogether(t *testing.T) {
	j := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	add := func(id, orgID, asset, decision string, signals ...string) {
		t.Helper()
		e := review.ScopeExpansion{ID: id, OrgID: orgID, Org: "acme", AssetType: "Netblock", Asset: asset, Confidence: 50,
			Signals: signals, SignalIDs: []string{"shared-irr-maintainer"}, Status: review.ProposalPending}
		if decision != "" {
			e.Advice = &review.ScopeAdvice{Model: "model m", Decision: decision, Confidence: 70}
		}
		if err := j.RecordScopeExpansion(e); err != nil {
			t.Fatal(err)
		}
	}
	add("hdom-1", "1", "198.51.100.0/24", review.ScopeAdviceReject, "same maintainer")
	add("hdom-2", "1", "203.0.113.0/24", review.ScopeAdviceReject, "same maintainer")
	add("hdom-3", "1", "192.0.2.0/24", "", "same maintainer")
	add("hdom-4", "2", "192.0.2.0/25", "", "same maintainer")               // another organization
	add("hdom-5", "1", "192.0.2.128/25", "", "same maintainer", "one more") // more evidence
	if _, err := j.SubmitNameKinds([]review.NameKindProposal{
		{ID: review.NameKindProposalID("9", "person", "Helpdesk"), RecordID: "9", RecordType: "ContactRecord", Label: "person", Name: "Helpdesk"},
		{ID: review.NameKindProposalID("10", "person", "helpdesk"), RecordID: "10", RecordType: "ContactRecord", Label: "person", Name: "helpdesk"},
	}); err != nil {
		t.Fatal(err)
	}

	recs, err := PendingRecords(j, nil)
	if err != nil || len(recs) != 6 {
		t.Fatalf("records = %d, %v", len(recs), err)
	}
	alike := map[string][]string{}
	for _, r := range recs {
		if r.Kind == "name_kind" && len(r.Entities) != 2 {
			t.Errorf("the name is of %v", r.Entities)
		}
		if r.Alike != "" {
			alike[r.Alike] = append(alike[r.Alike], r.ID)
			if q := r.AskAll(3); q != "Are these 3 networks part of acme?" {
				t.Errorf("question = %q", q)
			}
		}
	}
	if len(alike) != 3 {
		t.Errorf("alike = %q", alike)
	}
	if s, err := PendingProposalsSummary(j); err != nil || s.NameKinds != 1 || s.Total != 6 {
		t.Errorf("summary = %+v, %v", s, err)
	}

	e, err := ExplainAlike(j, []string{"hdom-1", "hdom-2", "hdom-3"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(e.Means, "Amass found signs that each of these 3 networks may belong to acme.") ||
		!strings.HasSuffix(e.Clues[0].Says, "also keeps those of each of these 3 networks.") ||
		len(e.Notes) != 1 || e.Notes[0] != "The AI model would reject 2 of them." {
		t.Errorf("explanation = %+v", e)
	}
	for _, ids := range [][]string{{"hdom-1"}, {"hdom-1", "hdom-4"}, {"hdom-1", "hdom-5"}, nil} {
		if _, err := ExplainAlike(j, ids, nil); err == nil {
			t.Errorf("%v are explained together", ids)
		}
	}
}
