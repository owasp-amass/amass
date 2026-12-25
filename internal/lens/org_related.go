// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// RelatedOrganizations is what an organization is also called, and the
// organizations recorded as related to it.
type RelatedOrganizations struct {
	// Names are its other names, as its sources write them.
	Names  []string           `json:"names,omitempty"`
	Groups []RelatedOrgsGroup `json:"groups,omitempty"`
}

// RelatedOrgsGroup are the organizations related to one in the same way.
type RelatedOrgsGroup struct {
	// Fit is how the organization asked about relates to these: FitPart
	// for those it is a part of, FitHasPart for its own parts.
	Fit           Fit          `json:"fit"`
	Organizations []RelatedOrg `json:"organizations"`
}

// RelatedOrg is one related organization.
type RelatedOrg struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// unbounded reads every edge: an organization has few of these.
func unbounded() bool { return true }

// RelatedOrganizationsOf reads an organization's other names and the
// organizations its stored relations lead to, directly. It reads only, and
// is nil for any other asset.
func RelatedOrganizationsOf(ctx context.Context, g graph.Graph, org graph.Asset) *RelatedOrganizations {
	if org.Type != "Organization" {
		return nil
	}
	out := &RelatedOrganizations{Names: otherNames(ctx, g, org)}
	for _, fit := range []Fit{FitPart, FitSubsidiary, FitHasPart, FitHasSubsidiary, FitAffiliate} {
		label, fromOther := fit.Relation()
		dirs := []string{"out"}
		if fromOther {
			dirs = []string{"in"}
		}
		if fit == FitAffiliate {
			// it reads the same both ways
			dirs = []string{"in", "out"}
		}
		group := RelatedOrgsGroup{Fit: fit}
		for _, dir := range dirs {
			edges, _, err := graph.ReadEdges(ctx, g, org.ID, dir, label, 0, unbounded)
			if err != nil {
				continue
			}
			read, _ := graph.FarAssets(ctx, g, org.ID, edges, nil)
			for _, e := range edges {
				id := e.ToID
				if dir == "in" {
					id = e.FromID
				}
				a, err := graph.AssetFrom(ctx, g, read, id)
				if err != nil || id == org.ID || slices.ContainsFunc(group.Organizations,
					func(o RelatedOrg) bool { return o.ID == id }) {
					continue
				}
				group.Organizations = append(group.Organizations, RelatedOrg{ID: id, Label: graph.AssetLabel(a)})
			}
		}
		if len(group.Organizations) > 0 {
			slices.SortFunc(group.Organizations, func(a, b RelatedOrg) int {
				return cmp.Compare(strings.ToLower(a.Label), strings.ToLower(b.Label))
			})
			out.Groups = append(out.Groups, group)
		}
	}
	return out
}

// otherNames are the names an organization is recorded under, besides the
// one it is shown by, each once however it is capitalized.
func otherNames(ctx context.Context, g graph.Graph, org graph.Asset) []string {
	names := []string{graph.ContentString(org, "name"), graph.ContentString(org, "legal_name")}
	if edges, _, err := graph.ReadEdges(ctx, g, org.ID, "out", "id", 0, unbounded); err == nil {
		read, _ := graph.FarAssets(ctx, g, org.ID, edges, nil)
		for _, e := range edges {
			a, err := graph.AssetFrom(ctx, g, read, e.ToID)
			if err != nil {
				continue
			}
			switch strings.ToLower(graph.ContentString(a, "id_type")) {
			case "org_name", "legal_name":
				names = append(names, graph.ContentString(a, "id"))
			}
		}
	}

	shown := strings.ToLower(graph.AssetLabel(org))
	written := map[string]string{}
	for _, n := range names {
		n = strings.TrimSpace(n)
		k := strings.ToLower(n)
		if n == "" || k == shown {
			continue
		}
		// the way a source writes it, rather than the key it is stored under
		if w, ok := written[k]; !ok || w == k {
			written[k] = n
		}
	}
	out := make([]string, 0, len(written))
	for _, n := range written {
		out = append(out, n)
	}
	slices.SortFunc(out, func(a, b string) int { return cmp.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return out
}
