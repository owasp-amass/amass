// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
)

// A strong signal found only through a domain the expansion admitted by
// itself counts as supporting, so it admits nothing on its own; one that a
// domain the caller named also shows stays strong.
func TestUnvettedSignals(t *testing.T) {
	fg := graphtest.FakeGraph{Assets: map[string]graph.Asset{}}
	page := func(id, host string) {
		fg.Assets[id] = graph.Asset{ID: id, Type: "URL", Key: "https://" + host + "/",
			Content: map[string]any{"url": "https://" + host + "/", "host": host}}
	}
	page("athletics", "acmeathletics.example")
	page("home", "www.acme.example")
	page("vendor", "vendor.example")
	fg.Assets["tag"] = graph.Asset{ID: "tag", Type: "Identifier", Key: "analytics_id:GTM-VENDOR1"}
	chain := func(own string) []graph.WitnessEdge {
		return []graph.WitnessEdge{{FromID: own, FromType: "URL", ToID: "tag", ToType: "Identifier", Label: "fingerprint"},
			{FromID: "vendor", FromType: "URL", ToID: "tag", ToType: "Identifier", Label: "fingerprint"}}
	}

	judge := newUnvettedJudge(context.Background(), fg, []string{"acmeathletics.example"},
		[]string{"acme.example", "acmeathletics.example"})
	chains := signalChains{}
	chains.add("vendor.example", SigSharedAnalyticsID, chain("athletics"))
	chains.add("vendor.example", SigHomepageLink, chain("home"))
	got := chains.unvetted(judge, "vendor.example", []string{SigSharedAnalyticsID, SigHomepageLink},
		LookupHorizontalSignal)
	if !slices.Equal(got, []string{SigSharedAnalyticsID}) {
		t.Errorf("unvetted = %v, want the analytics identifier alone", got)
	}

	d := HorizontalDomain{Domain: "vendor.example", SignalIDs: []string{SigSharedAnalyticsID, SigHomepageLink},
		UnvettedSignals: got}
	if v := HorizontalAdmission(d.SignalIDs, d.Lowered()); v.Admits {
		t.Errorf("a vendor tag found only through an unvetted domain admitted it: %+v", v)
	}

	// a service's tag reaches its host through the port edge
	fg.Assets["svc"] = graph.Asset{ID: "svc", Type: "Service", Key: "svc"}
	fg.Assets["athletics-host"] = graph.Asset{ID: "athletics-host", Type: "FQDN", Key: "acmeathletics.example",
		Content: map[string]any{"name": "acmeathletics.example"}}
	fg.Links = append(fg.Links, graph.Relation{ID: "p1", FromID: "athletics-host", ToID: "svc", Label: "port",
		Type: "PortRelation"})
	judge = newUnvettedJudge(context.Background(), fg, []string{"acmeathletics.example"},
		[]string{"acme.example", "acmeathletics.example"})
	svcChains := signalChains{}
	svcChains.add("vendor.example", SigSharedAnalyticsID, []graph.WitnessEdge{
		{FromID: "svc", FromType: "Service", ToID: "tag", ToType: "Identifier", Label: "fingerprint"},
		{FromID: "vendor", FromType: "URL", ToID: "tag", ToType: "Identifier", Label: "fingerprint"}})
	if got := svcChains.unvetted(judge, "vendor.example", []string{SigSharedAnalyticsID}, LookupHorizontalSignal); len(got) != 1 {
		t.Errorf("a tag on an unvetted domain's service: unvetted = %v", got)
	}

	// the same tag on a domain the caller named keeps the signal strong
	chains.add("vendor.example", SigSharedAnalyticsID, chain("home"))
	if got := chains.unvetted(judge, "vendor.example", []string{SigSharedAnalyticsID}, LookupHorizontalSignal); got != nil {
		t.Errorf("unvetted = %v with a named domain's tag too", got)
	}
	if got := chains.unvetted(nil, "vendor.example", []string{SigSharedAnalyticsID}, LookupHorizontalSignal); got != nil {
		t.Errorf("unvetted = %v without a judge", got)
	}
}

// A candidate found only through unvetted domains is one generation past
// what anyone vouched for: it is never in the expand set, and the named-site
// pivots read only vetted apexes.
func TestOnlyUnvettedCandidates(t *testing.T) {
	fg := graphtest.FakeGraph{Assets: map[string]graph.Asset{}}
	for _, h := range []string{"acme.example", "acmeathletics.example"} {
		fg.Assets[h] = graph.Asset{ID: h, Type: "FQDN", Key: h, Content: map[string]any{"name": h}}
	}
	judge := newUnvettedJudge(context.Background(), fg, []string{"acmeathletics.example"},
		[]string{"acme.example", "acmeathletics.example"})
	chains := signalChains{}
	viaAthletics := []graph.WitnessEdge{{FromID: "acmeathletics.example", FromType: "FQDN", ToID: "x", ToType: "FQDN"}}
	viaHome := []graph.WitnessEdge{{FromID: "acme.example", FromType: "FQDN", ToID: "x", ToType: "FQDN"}}
	chains.add("cousin.example", SigSharedNameServer, viaAthletics)
	chains.add("cousin.example", SigRedirectsOut, viaAthletics)
	chains.add("sibling.example", SigSharedNameServer, viaAthletics)
	chains.add("sibling.example", SigHomepageLink, viaHome)
	if !chains.onlyUnvetted(judge, "cousin.example", []string{SigSharedNameServer, SigRedirectsOut}) {
		t.Error("a candidate found only through an unvetted domain was not marked")
	}
	if chains.onlyUnvetted(judge, "sibling.example", []string{SigSharedNameServer, SigHomepageLink}) {
		t.Error("a candidate a vetted domain also shows was marked")
	}

	expand, review := HorizontalExpansion(RelatedDomainsReport{Domains: []HorizontalDomain{
		{Domain: "cousin.example", SignalIDs: []string{SigCertSubjectOrg, SigRegistrantOrg}, UnvettedOnly: true},
	}})
	if len(expand) != 0 || len(review) != 1 {
		t.Errorf("an unvetted-only candidate: expand %v, review %v", expand, review)
	}

	if got := vettedApexes(context.Background(), fg, []string{"acme.example", "acmeathletics.example"},
		[]string{"acmeathletics.example"}); !slices.Equal(got, []string{"acme.example"}) {
		t.Errorf("vetted apexes %v", got)
	}
}
