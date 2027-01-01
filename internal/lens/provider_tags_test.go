// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"testing"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/graphtest"
)

// A tag the vendor that serves the organization's site also carries on its
// own site is the vendor's: it ties none of the sites that carry it. The
// same tag shared with other sites alone still does.
func TestProviderTagTiesNoOne(t *testing.T) {
	fg := graphtest.FakeGraph{Assets: map[string]graph.Asset{}}
	fqdn := func(id string) {
		fg.Assets[id] = graph.Asset{ID: id, Type: "FQDN", Key: id, Content: map[string]any{"name": id}}
	}
	link := func(from, label, to string, content any) {
		fg.Links = append(fg.Links, graph.Relation{ID: from + "-" + label + "-" + to, FromID: from, ToID: to,
			Label: label, Type: "SimpleRelation", Content: content})
	}
	fqdn("acmeathletics.example")
	fqdn("ns1.vendor.example")
	fqdn("vendor.example")
	fqdn("otherschool.example")
	link("acmeathletics.example", "dns_record", "ns1.vendor.example",
		map[string]any{"header": map[string]any{"rr_type": 2}})

	fg.Assets["tag"] = graph.Asset{ID: "tag", Type: "Identifier", Key: "analytics_id:GTM-VENDOR1",
		Content: map[string]any{"id_type": "analytics_id", "id": "GTM-VENDOR1"}}
	fg.Assets["own"] = graph.Asset{ID: "own", Type: "Service", Key: "own"}
	link("acmeathletics.example", "port", "own", nil)
	link("own", "fingerprint", "tag", nil)
	for _, site := range []string{"vendor.example", "otherschool.example"} {
		fg.Assets["u-"+site] = graph.Asset{ID: "u-" + site, Type: "URL", Key: "https://" + site + "/",
			Content: map[string]any{"url": "https://" + site + "/", "host": site}}
		link("u-"+site, "domain", site, nil)
		link("u-"+site, "fingerprint", "tag", nil)
	}

	providers := providerApexes(context.Background(), fg, fg.Assets["acmeathletics.example"])
	if !providers["vendor.example"] || len(providers) != 1 {
		t.Fatalf("providers = %v", providers)
	}

	// a host below the domain is served by the domain's name servers too, and
	// by what its own records name
	fqdn("www.acmeathletics.example")
	fqdn("edge.cdn.example")
	link("www.acmeathletics.example", "dns_record", "edge.cdn.example",
		map[string]any{"header": map[string]any{"rr_type": 5}})
	if got := providerApexes(context.Background(), resolvingFake{fg}, fg.Assets["www.acmeathletics.example"]); !got["cdn.example"] ||
		!got["vendor.example"] || len(got) != 2 {
		t.Errorf("providers of a host below the domain = %v", got)
	}

	hub := hubCheck{rule: graph.HubRule{Limit: 25}, skips: &hubSkips{}}
	got := map[string]bool{}
	add := func(apex, _, _ string, _ ...graph.WitnessEdge) { got[apex] = true }
	fingerprintSiblings(context.Background(), fg, "own", "tag", SigSharedAnalyticsID, "shared analytics identifier",
		graph.WitnessEdge{}, hub, providers, add)
	if len(got) != 0 {
		t.Errorf("the vendor's tag tied %v", got)
	}

	fingerprintSiblings(context.Background(), fg, "own", "tag", SigSharedAnalyticsID, "shared analytics identifier",
		graph.WitnessEdge{}, hub, nil, add)
	if !got["vendor.example"] || !got["otherschool.example"] {
		t.Errorf("without the vendor known, the tag tied %v", got)
	}
}

// resolvingFake finds a name by itself.
type resolvingFake struct{ graphtest.FakeGraph }

func (r resolvingFake) ResolveAsset(_ context.Context, s graph.AssetSelector, _ int) (graph.AssetResolution, error) {
	out := graph.AssetResolution{Query: s}
	if a, ok := r.Assets[s.Value]; ok {
		out.Candidates = append(out.Candidates, graph.OrganizationCandidate{Asset: a})
	}
	return out, nil
}
