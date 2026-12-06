// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/lens"
)

// analyst is a person who reviews.
const analyst = "analyst"

// precisionEntry is an ownership proposal in a status, given it by the
// reviewer; with no reviewer nothing was decided about it.
func precisionEntry(status, reviewer string, signals ...string) OwnershipEntry {
	e := OwnershipEntry{Status: status, Proposal: OwnershipProposal{SignalIDs: signals}}
	if reviewer != "" {
		e.Outcome = &OwnershipOutcome{Status: status, Reviewer: reviewer}
	}
	return e
}

func ownershipWeight(t *testing.T, id string) float64 {
	t.Helper()

	def, ok := lens.LookupOwnershipSignal(id)
	if !ok {
		t.Fatalf("no ownership signal %s", id)
	}
	return def.Weight
}

// Each signal is judged by what a person decided about the proposals it
// stood behind. What a rule or a model applied or rejected says nothing
// until a person reviews it, a person's retraction of it counts against the
// signal, a re-check's does not, and a signal with few decisions by a
// person is flagged and listed after the measured ones.
func TestSignalPrecisions(t *testing.T) {
	const details, hosting, caa = "shared-registrant-details", "hosting-in-footprint", "caa-account-binding"

	var entries []OwnershipEntry
	for range 4 {
		entries = append(entries, precisionEntry(ProposalApplied, analyst, details, hosting))
	}
	entries = append(entries,
		precisionEntry(ProposalRejected, analyst, hosting),
		precisionEntry(ProposalRejected, analyst, hosting),
		precisionEntry(ProposalApplied, analyst, details),
		precisionEntry(ProposalRetracted, RecheckReviewer, details),
		precisionEntry(ProposalRetracted, analyst, details),
		precisionEntry(ProposalApplied, AutomaticReviewer, details),
		precisionEntry(ProposalApplied, AutomaticReviewer, caa),
		precisionEntry(ProposalRejected, ClassifierReviewer("own-1"), caa),
		precisionEntry(ProposalPending, "", caa),
		// a person took a model's rejection back: it waits for them
		precisionEntry(ProposalPending, analyst, caa),
		precisionEntry(ProposalApplied, analyst),
	)

	rows := SignalPrecisions(entries)
	if len(rows) != 3 {
		t.Fatalf("rows = %+v; want three signals", rows)
	}

	want := []SignalPrecision{
		{Signal: hosting, Weight: ownershipWeight(t, hosting), Applied: 4, Rejected: 2, Precision: 4.0 / 6},
		{Signal: details, Weight: ownershipWeight(t, details), Applied: 5, Rejected: 1, Automatic: 1, Retracted: 1,
			Precision: 5.0 / 6},
		{Signal: caa, Weight: ownershipWeight(t, caa), Automatic: 2, Pending: 2, Thin: true},
	}
	for i, w := range want {
		if rows[i] != w {
			t.Errorf("row %d = %+v; want %+v", i, rows[i], w)
		}
	}

	text := FormatSignalPrecisions(rows, "ownership proposals")
	for _, s := range []string{hosting, "0.67", "-*", "automatic", "weight"} {
		if !strings.Contains(text, s) {
			t.Errorf("report lacks %q:\n%s", s, text)
		}
	}
	if got := FormatSignalPrecisions(nil, "ownership proposals"); !strings.Contains(got, "No ownership proposals") {
		t.Errorf("empty report = %q", got)
	}
}

// Scope expansions are judged the same way, a domain's by the
// related-domain signals and a netblock's or an autonomous system's by the
// infrastructure signals. One an ownership brought carries that ownership's
// signals and is left out.
func TestScopeSignalPrecisions(t *testing.T) {
	all := []ScopeExpansion{
		{Asset: "acme.net", SignalIDs: []string{lens.SigRegistrantOrg, lens.SigReverseDNSOwnNetwork},
			Status: ProposalApplied, Reviewer: AutomaticReviewer},
		{Asset: "acme.org", AssetType: "FQDN", SignalIDs: []string{lens.SigRegistrantOrg},
			Status: ProposalApplied, Reviewer: analyst},
		{Asset: "acme.io", SignalIDs: []string{lens.SigReverseDNSOwnNetwork}, Status: ProposalRejected,
			Reviewer: analyst},
		{Asset: "acme.dev", SignalIDs: []string{lens.SigReverseDNSOwnNetwork}, Status: ProposalRetracted,
			Reviewer: analyst},
		{Asset: "acme.app", SignalIDs: []string{lens.SigReverseDNSOwnNetwork}, Status: ProposalRetracted,
			Reviewer: RecheckReviewer},
		{Asset: "acme.info", SignalIDs: []string{lens.SigReverseDNSOwnNetwork}, Status: ProposalPending},
		{Asset: "acme-mail.org", SignalIDs: []string{lens.SigSharedMX}, Status: ProposalRejected,
			Reviewer: DeciderReviewer("model example-1")},
		{Asset: "192.0.2.0/24", AssetType: "Netblock", SignalIDs: []string{lens.SigIPNetRegistrantOrg},
			Status: ProposalApplied, Reviewer: AutomaticReviewer},
		{Asset: "64500", AssetType: "AutonomousSystem", SignalIDs: []string{lens.SigASNRegistrantOrg},
			Status: ProposalRejected, Reviewer: analyst},
		// brought by an ownership: the ownership's signals, not the scope's
		{Asset: "acme-portal.net", SignalIDs: []string{"shared-registrant-details", "certificate-key-reuse"},
			Status: ProposalApplied, Reviewer: ClassifierReviewer("own-1")},
		{Asset: "198.51.100.0/24", AssetType: "Netblock", SignalIDs: []string{"txt-verification-token"},
			Status: ProposalPending},
		// an old record that names no signal
		{Asset: "acme.biz", Status: ProposalApplied, Reviewer: analyst},
	}

	domains, infrastructure, leftOut := ScopeSignalPrecisions(all)
	if leftOut != 3 {
		t.Errorf("left out %d, want 3", leftOut)
	}

	weight := func(lookup func(string) (lens.OwnershipSignal, bool), id string) float64 {
		def, ok := lookup(id)
		if !ok {
			t.Fatalf("no signal %s", id)
		}
		return def.Weight
	}
	byID := func(rows []SignalPrecision) map[string]SignalPrecision {
		out := map[string]SignalPrecision{}
		for _, r := range rows {
			out[r.Signal] = r
		}
		return out
	}

	got := byID(domains)
	for _, w := range []SignalPrecision{
		{Signal: lens.SigRegistrantOrg, Applied: 1, Automatic: 1, Precision: 1, Thin: true},
		{Signal: lens.SigReverseDNSOwnNetwork, Rejected: 2, Automatic: 1, Retracted: 1, Pending: 1, Thin: true},
		{Signal: lens.SigSharedMX, Automatic: 1, Thin: true},
	} {
		w.Weight = weight(lens.LookupHorizontalSignal, w.Signal)
		if got[w.Signal] != w {
			t.Errorf("related-domain %s = %+v; want %+v", w.Signal, got[w.Signal], w)
		}
	}
	if len(got) != 3 {
		t.Errorf("related-domain rows = %+v; want three signals", domains)
	}

	got = byID(infrastructure)
	for _, w := range []SignalPrecision{
		{Signal: lens.SigIPNetRegistrantOrg, Automatic: 1, Thin: true},
		{Signal: lens.SigASNRegistrantOrg, Rejected: 1, Thin: true},
	} {
		w.Weight = weight(lens.LookupInfrastructureSignal, w.Signal)
		if got[w.Signal] != w {
			t.Errorf("infrastructure %s = %+v; want %+v", w.Signal, got[w.Signal], w)
		}
	}
	if len(got) != 2 {
		t.Errorf("infrastructure rows = %+v; want two signals", infrastructure)
	}
}

// A person's retraction of an automatic admission names only the expansion
// it takes back. The journal still knows the signals the admission rested
// on, and the report counts the retraction against them.
func TestPrecisionReportCountsARetractionAgainstItsSignals(t *testing.T) {
	j := &Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	record := func(e ScopeExpansion) {
		t.Helper()

		e.OrgID, e.Org = "org-1", "Acme"
		if err := j.RecordScopeExpansion(e); err != nil {
			t.Fatal(err)
		}
	}

	record(ScopeExpansion{Asset: "acme.net", Confidence: 96, SignalIDs: []string{lens.SigSOAMailboxOwn,
		lens.SigReverseDNSOwnNetwork}, Status: ProposalApplied, Reviewer: AutomaticReviewer})
	record(ScopeExpansion{Asset: "acme.net", Status: ProposalRetracted, Reviewer: analyst})
	record(ScopeExpansion{Asset: "acme.org", Confidence: 50, SignalIDs: []string{lens.SigReverseDNSOwnNetwork},
		Status: ProposalPending})
	if _, err := DecideScopeExpansion(j, ScopeExpansionID("org-1", "", "acme.org"), ProposalApplied, analyst); err != nil {
		t.Fatal(err)
	}

	r, err := SignalPrecisionReport(j)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Ownership) != 0 || len(r.Infrastructure) != 0 || r.LeftOut != 0 {
		t.Errorf("report = %+v; want related-domain rows only", r)
	}
	for _, row := range r.RelatedDomain {
		switch row.Signal {
		case lens.SigSOAMailboxOwn:
			if row.Rejected != 1 || row.Applied != 0 {
				t.Errorf("%s = %+v; want the retraction counted against it", row.Signal, row)
			}
		case lens.SigReverseDNSOwnNetwork:
			if row.Rejected != 1 || row.Applied != 1 || row.Precision != 0.5 {
				t.Errorf("%s = %+v; want one approval and one retraction", row.Signal, row)
			}
		default:
			t.Errorf("unexpected signal %s", row.Signal)
		}
	}
	if len(r.RelatedDomain) != 2 {
		t.Errorf("related-domain rows = %+v; want two signals", r.RelatedDomain)
	}

	text := FormatPrecisionReport(r)
	for _, s := range []string{"Ownership signals", "No ownership proposals", "Related-domain signals",
		lens.SigReverseDNSOwnNetwork, "0.50*", "Infrastructure signals", "a person's decisions only"} {
		if !strings.Contains(text, s) {
			t.Errorf("report lacks %q:\n%s", s, text)
		}
	}
}
