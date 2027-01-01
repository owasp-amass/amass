// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"

	"github.com/owasp-amass/amass/v6/internal/explore"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/viz"
)

// maxCorrelationDomains bounds the domains a correlation overlay gives.
const maxCorrelationDomains = 1000

// correlationView is the correlation of an organization as the explorer
// overlays it: the organization, and its domains by ring, each with the
// signals that tied it to the organization.
type correlationView struct {
	Org     explore.Node        `json:"org"`
	Domains []correlationDomain `json:"domains"`
	// Rings counts the domains in each ring.
	Rings map[string]int `json:"rings"`
	// Truncated is set when the organization has more domains than the
	// overlay gives.
	Truncated bool `json:"truncated,omitempty"`
}

// correlationDomain is one domain of the overlay. ID is the stored domain's
// asset ID, empty for a domain the lens names that is not stored.
type correlationDomain struct {
	ID      string   `json:"id,omitempty"`
	Name    string   `json:"name"`
	Ring    string   `json:"ring"`
	Score   int      `json:"score,omitempty"`
	Signals []string `json:"signals,omitempty"`
}

// correlationOverlay finds the correlation of an asset's organization (the
// organization itself, or a domain's), as the correlation view draws it.
func (v *VizLinks) correlationOverlay(ctx context.Context, id string) (correlationView, error) {
	nodes, edges, org, err := correlation(ctx, v.shared(ctx), v.Journal, id)
	if err != nil {
		return correlationView{}, err
	}

	out := correlationView{Org: explore.NodeOf(org), Domains: []correlationDomain{}, Rings: map[string]int{}}
	signals := map[int][]string{}
	for _, e := range edges {
		if e.From == 0 && e.Kind != "" {
			signals[e.To] = append(signals[e.To], e.Kind)
		}
	}
	resolver, _ := v.Runner.Graph.(graph.AssetResolver)
	for i, n := range nodes {
		if i == 0 || n.Ring == viz.RingOrganization {
			continue
		}
		if len(out.Domains) == maxCorrelationDomains {
			out.Truncated = true
			break
		}
		d := correlationDomain{Name: n.Label, Ring: n.Ring, Score: n.Score, Signals: signals[i]}
		if resolver != nil {
			res, err := resolver.ResolveAsset(ctx, graph.AssetSelector{Type: "FQDN", Field: "name", Value: n.Label}, 1)
			if err == nil && len(res.Candidates) > 0 {
				d.ID = res.Candidates[0].Asset.ID
			}
		}
		out.Rings[n.Ring]++
		out.Domains = append(out.Domains, d)
	}
	return out, nil
}
