// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// seenOn is a day counted from a fixed start, for the times of a fixture.
func seenOn(day int) time.Time {
	return time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, day)
}

// agedGraph is a graph with an evidence age policy.
type agedGraph struct {
	graphtest.FakeGraph
	off   bool
	scale float64
	days  map[string]int
}

func (g agedGraph) StaleAfter(signal string, catalogDays int) (time.Duration, bool) {
	if g.off {
		return 0, false
	}
	if d, ok := g.days[signal]; ok {
		catalogDays = d
	}
	return graph.StaleWindow(catalogDays, g.scale)
}

// A relationship is stale evidence when its source was seen again, later
// than the signal allows, and the relationship was not.
func TestStalenessJudge(t *testing.T) {
	g := graphtest.FakeGraph{Assets: map[string]graph.Asset{}, EvidenceByID: map[string][]graph.Evidence{}}
	asset := func(id string, day int) {
		a := graph.Asset{ID: id, Type: "FQDN", Key: id}
		if day >= 0 {
			a.LastSeen = seenOn(day)
		}
		g.Assets[id] = a
	}
	edge := func(id, from, to string, day int) graph.WitnessEdge {
		r := graph.Relation{ID: id, FromID: from, ToID: to, Label: "name_server", Type: "SimpleRelation"}
		if day >= 0 {
			r.LastSeen = seenOn(day)
		}
		g.Links = append(g.Links, r)
		return graph.WitnessEdge{EdgeID: id, Label: "name_server", RelationType: "SimpleRelation", FromID: from, ToID: to}
	}

	asset("seen-again", 200)
	asset("not-seen-again", 10)
	asset("no-time", -1)
	asset("ns", 200)
	gone := edge("gone", "seen-again", "ns", 0)
	still := edge("still", "seen-again", "ns", 190)
	old := edge("old", "not-seen-again", "ns", 0)
	undated := edge("undated", "seen-again", "ns", -1)
	unknown := edge("unknown", "no-time", "ns", 0)
	decided := edge("decided", "seen-again", "ns", 0)
	g.EvidenceByID["decided"] = []graph.Evidence{{SourceID: "amass-ai"}}
	turned := graph.WitnessEdge{EdgeID: "gone", Label: "name_server", FromID: "ns", ToID: "seen-again"}
	value := graph.WitnessEdge{Label: "same_value", RelationType: MatchedValueRelation, FromID: "seen-again", ToID: "ns"}
	missing := graph.WitnessEdge{EdgeID: "no-such-edge", Label: "name_server", FromID: "seen-again", ToID: "ns"}

	ages := OwnershipSignal{ID: "ages", StaleAfterDays: 60}
	chain := func(w ...graph.WitnessEdge) [][]graph.WitnessEdge { return [][]graph.WitnessEdge{w} }
	for _, tc := range []struct {
		name string
		def  OwnershipSignal
		ways [][]graph.WitnessEdge
		want bool
	}{
		{"not seen again for 200 days", ages, chain(gone), true},
		{"seen 10 days before its source", ages, chain(still), false},
		{"its source was not seen again either", ages, chain(old), false},
		{"a relationship with no time", ages, chain(undated), false},
		{"a source with no time", ages, chain(unknown), false},
		{"kept by a decision", ages, chain(decided), false},
		{"named the other way round", ages, chain(turned), true},
		{"a matched value", ages, chain(value), false},
		{"a relationship that is not stored", ages, chain(missing), false},
		{"one stale link in a chain", ages, chain(still, gone), true},
		{"a second way that is fresh", ages, [][]graph.WitnessEdge{{gone}, {still}}, false},
		{"every way stale", ages, [][]graph.WitnessEdge{{gone}, {still, gone}}, true},
		{"no evidence", ages, nil, false},
		{"a signal that does not age", OwnershipSignal{ID: "dated"}, chain(gone), false},
		{"a window longer than the gap", OwnershipSignal{ID: "slow", StaleAfterDays: 365}, chain(gone), false},
	} {
		if got := newStalenessJudge(context.Background(), g).stale(tc.def, tc.ways); got != tc.want {
			t.Errorf("%s: stale %v, want %v", tc.name, got, tc.want)
		}
	}

	// options.evidence_age reaches the judge through the graph
	for _, tc := range []struct {
		name string
		g    agedGraph
		want bool
	}{
		{"as the catalog says", agedGraph{FakeGraph: g, scale: 1}, true},
		{"turned off", agedGraph{FakeGraph: g, off: true}, false},
		{"scaled past the gap", agedGraph{FakeGraph: g, scale: 4}, false},
		{"the signal's own days, never", agedGraph{FakeGraph: g, scale: 1, days: map[string]int{"ages": 0}}, false},
		{"the signal's own days, longer", agedGraph{FakeGraph: g, scale: 1, days: map[string]int{"ages": 300}}, false},
		{"the signal's own days, shorter", agedGraph{FakeGraph: g, scale: 1, days: map[string]int{"ages": 5}}, true},
	} {
		if got := newStalenessJudge(context.Background(), tc.g).stale(ages, chain(gone)); got != tc.want {
			t.Errorf("%s: stale %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A window is on the signals a run reads again, and on none that is a dated
// document, a name comparison or a negative signal.
func TestCatalogStaleWindows(t *testing.T) {
	for use, signals := range map[string][]OwnershipSignal{UseOwnedAsset: OwnershipSignals(),
		UseRelatedDomain: HorizontalSignals()} {
		for _, s := range signals {
			if !slices.Contains([]int{0, 60, 180}, s.StaleAfterDays) {
				t.Errorf("%s %s: a window of %d days, want 60, 180 or none", use, s.ID, s.StaleAfterDays)
			}
			if s.StaleAfterDays > 0 && (s.Strength == StrengthNegative || strings.Contains(s.Matcher, "certificate_")) {
				t.Errorf("%s %s: a window on a signal that does not age", use, s.ID)
			}
		}
	}
	for id, want := range map[string]int{SigNameServerOwn: 60, SigReverseDNSOwnNetwork: 60, SigRegistrantOrg: 180,
		SigOfficialWebsite: 180, SigCertSubjectOrg: 0, SigLookalikeName: 0} {
		if s, _ := LookupHorizontalSignal(id); s.StaleAfterDays != want {
			t.Errorf("related-domain %s: %d days, want %d", id, s.StaleAfterDays, want)
		}
	}
	for id, want := range map[string]int{"self-hosted-dns": 60, "shared-registrant-details": 180,
		"certificate-key-reuse": 0, "name-token": 0} {
		if s, _ := LookupOwnershipSignal(id); s.StaleAfterDays != want {
			t.Errorf("ownership %s: %d days, want %d", id, s.StaleAfterDays, want)
		}
	}

	if err := validStaleAfter(OwnershipSignal{ID: "a", StaleAfterDays: -1}); err == nil {
		t.Error("a negative window was accepted")
	}
	if err := validStaleAfter(OwnershipSignal{ID: "a", StaleAfterDays: 60, Strength: StrengthNegative}); err == nil {
		t.Error("a window on a negative signal was accepted")
	}
}

// A strong ownership signal whose evidence is stale counts as supporting:
// two of them propose nothing, and still send the candidate to review.
func TestStaleSignalsScoreAsSupporting(t *testing.T) {
	fresh := []GapSignal{{Signal: "txt-verification-token"}, {Signal: "caa-account-binding"}}
	if _, d := ScoreGap(fresh, true); d != GapPropose {
		t.Fatalf("two strong signals: %s, want propose", d)
	}
	stale := []GapSignal{{Signal: "txt-verification-token", Stale: true}, {Signal: "caa-account-binding", Stale: true}}
	if _, d := ScoreGap(stale, true); d != GapReview {
		t.Errorf("two stale strong signals: %s, want review", d)
	}
	// one of them fresh is the strong signal, and the stale one corroborates
	if _, d := ScoreGap([]GapSignal{stale[0], fresh[1]}, true); d != GapPropose {
		t.Errorf("a fresh strong signal with a stale one: %s, want propose", d)
	}

	d := HorizontalDomain{ContributedSignals: []string{SigRegistrantOrg},
		StaleSignals: []string{SigNameServerOwn, SigRegistrantOrg}}
	if got := d.Lowered(); !slices.Equal(got, []string{SigRegistrantOrg, SigNameServerOwn}) {
		t.Errorf("lowered = %v", got)
	}
	if got := (HorizontalDomain{ContributedSignals: []string{SigRegistrantOrg}}).Lowered(); len(got) != 1 {
		t.Errorf("lowered with nothing stale = %v", got)
	}
}

// A sister domain delegated to the organization's own name server has the
// strong name-server signal while the delegation is seen with the domain.
// Once the domain is seen again without it for longer than the signal's
// window, the signal is stale: still listed, and no longer strong.
func TestStaleDelegationIsNoLongerStrong(t *testing.T) {
	sister := func(delegationDay int) HorizontalDomain {
		t.Helper()

		g := relatedDomainsGraph()
		for id, name := range map[string]string{"ns_own": "ns1.acme.net", "fq_sister": "acme-sister.org"} {
			g.Assets[id] = graph.Asset{ID: id, Type: "FQDN", Key: name, Content: map[string]any{"name": name},
				LastSeen: seenOn(100)}
		}
		for i, from := range []string{"fq_acme_net", "fq_sister"} {
			r := graph.Relation{ID: "stale" + from, FromID: from, ToID: "ns_own", Label: "dns_record",
				Type: "BasicDNSRelation", Content: map[string]any{"header": map[string]any{"rr_type": RRTypeNS}}}
			if i == 1 {
				r.LastSeen = seenOn(delegationDay)
			}
			g.Links = append(g.Links, r)
		}

		r, err := FindRelatedDomains(context.Background(), g, nil, "acme")
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range r.Domains {
			if d.Domain == "acme-sister.org" {
				if text := FormatRelatedDomainsReport(r); strings.Contains(text, "stale evidence") != (len(d.StaleSignals) > 0) {
					t.Errorf("the report and the domain disagree about stale evidence:\n%s", text)
				}
				return d
			}
		}
		t.Fatalf("acme-sister.org is not a candidate: %+v", r.Domains)
		return HorizontalDomain{}
	}

	d := sister(95)
	if _, strong := HorizontalScore(d.SignalIDs, d.Lowered()); !strong || len(d.StaleSignals) != 0 ||
		d.AdmissionReason != "only the candidate says so" {
		t.Errorf("a delegation seen 5 days before the domain: %+v, want the strong signal", d)
	}

	d = sister(0)
	if !slices.Equal(d.SignalIDs, []string{SigNameServerOwn}) || !slices.Equal(d.StaleSignals, []string{SigNameServerOwn}) {
		t.Errorf("a delegation not seen for 100 days: signals %v, stale %v", d.SignalIDs, d.StaleSignals)
	}
	if _, strong := HorizontalScore(d.SignalIDs, d.Lowered()); strong || d.Admission != "review" ||
		d.AdmissionReason != "no strong signal" {
		t.Errorf("a delegation not seen for 100 days: %+v, want no strong signal", d)
	}
	if d.Confidence != HorizontalConfidence(SigNameServerOwn) {
		t.Errorf("confidence %d, want %d: a stale signal keeps its weight", d.Confidence,
			HorizontalConfidence(SigNameServerOwn))
	}
}
