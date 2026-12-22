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

// redirectGraph searches URLs by text, and, when into is set, reads the
// relations into the matching URLs directly, counting the searches for
// pages naming the namespace.
type redirectGraph struct {
	graphtest.VendorGraph
	into        bool
	urlSearches *int
}

func (g redirectGraph) FindByTagValue(context.Context, string, string, string, bool, int) ([]graph.Asset, bool, error) {
	return nil, false, nil
}

func (g redirectGraph) FindByAttribute(_ context.Context, assetType, _, value string, _ bool, _ int) ([]graph.Asset,
	bool, error) {
	if assetType != "URL" {
		return nil, false, nil
	}
	// other signals search pages too (for security.txt files); only the
	// search for pages naming the namespace is counted
	if value == "owasp.org" {
		*g.urlSearches++
	}
	var out []graph.Asset
	for _, a := range g.Assets {
		if a.Type == "URL" && strings.Contains(graph.ContentString(a, "url"), value) {
			out = append(out, a)
		}
	}
	return out, false, nil
}

func (g redirectGraph) RelationsInto(_ context.Context, label, assetType, _, value string, _ bool) ([]graph.Relation,
	error) {
	if !g.into {
		return nil, graph.ErrUnsupported
	}
	var out []graph.Relation
	for _, l := range g.Links {
		to := g.Assets[l.ToID]
		if l.Label == label && to.Type == assetType && strings.Contains(graph.ContentString(to, "url"), value) {
			out = append(out, l)
		}
	}
	return out, nil
}

// A page of another host redirecting into the namespace makes its host a
// candidate, read the same from the redirects into its pages as from its
// pages; the store that reads the redirects directly is not asked for its
// pages.
func TestPageRedirectsReadFromRelations(t *testing.T) {
	for _, into := range []bool{false, true} {
		g := redirectGraph{VendorGraph: graphtest.VendorFixture(), into: into, urlSearches: new(int)}
		url := func(id, raw, host string) {
			g.Assets[id] = graph.Asset{ID: id, Type: "URL", Key: raw,
				Content: map[string]any{"url": raw, "host": host}}
		}
		url("u-home", "https://www.owasp.org/", "www.owasp.org")
		url("u-old", "https://owasp-legacy.example/", "owasp-legacy.example")
		g.Assets["legacy"] = graph.Asset{ID: "legacy", Type: "FQDN", Key: "owasp-legacy.example",
			Content: map[string]any{"name": "owasp-legacy.example"}}
		g.Assets["promo"] = graph.Asset{ID: "promo", Type: "FQDN", Key: "owasp-promo.example",
			Content: map[string]any{"name": "owasp-promo.example"}}
		g.Assets["promo-svc"] = graph.Asset{ID: "promo-svc", Type: "Service", Key: "promo-svc"}
		g.Links = append(g.Links,
			graph.Relation{ID: "redir", FromID: "u-old", ToID: "u-home", Label: "redirects_to", Type: "SimpleRelation"},
			graph.Relation{ID: "old-dom", FromID: "u-old", ToID: "legacy", Label: "domain", Type: "SimpleRelation"},
			graph.Relation{ID: "promo-port", FromID: "promo", ToID: "promo-svc", Label: "port", Type: "PortRelation"},
			graph.Relation{ID: "promo-redir", FromID: "promo-svc", ToID: "u-home", Label: "redirects_to",
				Type: "SimpleRelation"})

		r, err := SearchOwnershipGaps(context.Background(), g,
			graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}, g.Assets["owasp"])
		if err != nil {
			t.Fatal(err)
		}
		via := map[string]string{}
		for _, c := range r.Candidates {
			for _, s := range c.Signals {
				if strings.Contains(s.Via, "redirects_to") {
					via[c.AssetID] = s.Via
				}
			}
		}
		if via["legacy"] != "URL redirects_to URL" {
			t.Errorf("relations read directly %v: the redirecting page's host is no candidate: %v", into, via)
		}
		// a service's redirect is a relation the header search does not read
		if into && via["promo"] != "Service redirects_to URL" {
			t.Errorf("the redirecting service's name is no candidate: %v", via)
		}
		if into && *g.urlSearches != 0 {
			t.Errorf("the pages were searched %d time(s) though the redirects were read directly", *g.urlSearches)
		}
	}
}
