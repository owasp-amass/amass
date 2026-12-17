// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package viz

import (
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// An in-scope domain the lens also finds by the organization's own signals
// (its own analytics ID and favicon match themselves) is drawn as the
// organization's own: one edge named by what ties it, drawn as the view's
// own with the stored relations it stands for; no signals, no score.
func TestCorrelationOwnDomainHasNoSignals(t *testing.T) {
	org := graph.Asset{ID: "o1", Type: "Organization", Content: map[string]any{"name": "Acme Corporation"}}
	report := lens.RelatedDomainsReport{OrgID: "o1", Org: "Acme Corporation", OwnDomains: []string{"acme.example"},
		OwnTie: lens.OwnTieRegistrant,
		Domains: []lens.HorizontalDomain{
			{Domain: "acme.example", Confidence: 90,
				SignalIDs: []string{"official-website", "shared-analytics-id", "shared-favicon"}},
			{Domain: "acme-shop.example", Confidence: 70, SignalIDs: []string{"shared-analytics-id"}},
		}}
	expansions := []review.ScopeExpansion{
		{ID: "x1", OrgID: "o1", Asset: "acme.example", SignalIDs: []string{"allowed-origin"},
			Status: review.ProposalPending},
	}

	nodes, edges := CorrelationGraph(org, report, expansions)
	var own Node
	for _, n := range nodes {
		if n.Label == "acme.example" {
			own = n
		}
	}
	if own.Ring != RingInScope || own.Score != 0 || strings.Contains(own.Title, "analytics") {
		t.Errorf("own domain = %+v", own)
	}
	var ownEdges, shopEdges []Edge
	for _, e := range edges {
		switch nodes[e.To].Label {
		case "acme.example":
			ownEdges = append(ownEdges, e)
		case "acme-shop.example":
			shopEdges = append(shopEdges, e)
		}
	}
	if len(ownEdges) != 1 || ownEdges[0].Label != "registrant" || ownEdges[0].Kind != "" || !ownEdges[0].Derived ||
		!strings.Contains(ownEdges[0].Title, "--registrant_contact--> ContactRecord") {
		t.Errorf("own domain edges = %+v", ownEdges)
	}
	if len(shopEdges) != 1 || shopEdges[0].Kind != "shared-analytics-id" {
		t.Errorf("candidate edges = %+v", shopEdges)
	}

	m := MermaidCorrelation(nodes, edges)
	if !strings.Contains(m, `org -->|"registrant (1)"| in_scope`) || strings.Contains(m, `"shared-favicon (1)"| in_scope`) {
		t.Errorf("mermaid:\n%s", m)
	}
}
