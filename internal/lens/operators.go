// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

const (
	// operatorMinBlocks is how many of an operator's networks must be
	// registered to one other organization before it is proposed as the
	// operator's parent.
	operatorMinBlocks = 3
	// operatorMaxBlocks bounds how many of one operator's networks are read.
	operatorMaxBlocks = 100
	// operatorShown is how many of the networks a proposal names.
	operatorShown = 5
)

// OperatorParent is an organization that operates networks another
// organization registered: a cloud provider's published ranges name the
// operator (provider), and the registry's records of the same networks
// name the registrant. The registrant is proposed, for review, as the
// operator's parent organization.
type OperatorParent struct {
	Operator   graph.Asset `json:"operator"`
	Registrant graph.Asset `json:"registrant"`
	// Networks are some of the networks both hold, and Count how many;
	// Read is how many of the operator's networks with a registrant were
	// read.
	Networks []string `json:"networks"`
	Count    int      `json:"count"`
	Read     int      `json:"read"`
}

// FindOperatorParents reads each stored organization that operates
// networks (Netblock --provider--> Organization) and the registrant of
// each network's registration (Netblock --registration--> IPNetRecord
// --registrant--> ContactRecord --organization--> Organization). An
// operator whose networks are mostly registered to one other
// organization, at least operatorMinBlocks of them, is reported with it,
// unless the two are already linked as parent and subsidiary. It only
// reads.
func FindOperatorParents(ctx context.Context, g graph.Graph) ([]OperatorParent, error) {
	orgs, err := g.FindAssets(ctx, "Organization", time.Time{}, 0)
	if err != nil {
		return nil, err
	}
	read := func(id, dir, label string, max int) []graph.Relation {
		edges, _, err := graph.ReadEdges(ctx, g, id, dir, label, max, func() bool { return true })
		if err != nil {
			return nil
		}
		return edges
	}
	var out []OperatorParent
	for _, op := range orgs {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		provided := read(op.ID, "in", "provider", operatorMaxBlocks)
		if len(provided) < operatorMinBlocks {
			continue
		}
		counts := map[string]int{}
		networks := map[string][]string{}
		withRegistrant := 0
		for _, p := range provided {
			block, err := g.GetAsset(ctx, p.FromID)
			if err != nil || block.Type != "Netblock" {
				continue
			}
			owners := map[string]bool{}
			for _, reg := range read(block.ID, "out", "registration", 5) {
				for _, rt := range read(reg.ToID, "out", "registrant", 5) {
					for _, o := range read(rt.ToID, "out", "organization", 5) {
						if o.ToID != op.ID {
							owners[o.ToID] = true
						}
					}
				}
			}
			if len(owners) > 0 {
				withRegistrant++
			}
			for id := range owners {
				counts[id]++
				networks[id] = append(networks[id], graph.AssetLabel(block))
			}
		}
		best, n := "", 0
		for id, c := range counts {
			if c > n || (c == n && id < best) {
				best, n = id, c
			}
		}
		// most of the operator's registered networks, and enough of them
		if best == "" || n < operatorMinBlocks || n*2 <= withRegistrant || linkedAsParent(ctx, g, best, op.ID) {
			continue
		}
		reg, err := g.GetAsset(ctx, best)
		// two records of one name are one company, which the duplicate
		// search merges: not a parent and its subsidiary
		if err != nil || sameOrgName(op, reg) {
			continue
		}
		shown := networks[best]
		sort.Strings(shown)
		if len(shown) > operatorShown {
			shown = shown[:operatorShown]
		}
		out = append(out, OperatorParent{Operator: op, Registrant: reg, Networks: shown, Count: n, Read: withRegistrant})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out, nil
}

// sameOrgName reports whether two organizations carry the same name.
func sameOrgName(a, b graph.Asset) bool {
	name := func(o graph.Asset) string { return strings.ToLower(strings.TrimSpace(graph.AssetLabel(o))) }
	return name(a) != "" && name(a) == name(b)
}

// linkedAsParent reports whether two organizations are already linked as
// parent and subsidiary or unit, either way.
func linkedAsParent(ctx context.Context, g graph.Graph, a, b string) bool {
	for _, pair := range [][2]string{{a, b}, {b, a}} {
		for _, label := range []string{"subsidiary", "org_unit"} {
			edges, _, err := graph.ReadEdges(ctx, g, pair[0], "out", label, 0, func() bool { return true })
			if err != nil {
				continue
			}
			for _, e := range edges {
				if e.ToID == pair[1] {
					return true
				}
			}
		}
	}
	return false
}
