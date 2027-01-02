// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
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
// --registrant_contact--> ContactRecord --organization--> Organization). An
// operator whose networks are mostly registered to one other
// organization, at least operatorMinBlocks of them, is reported with it,
// unless the two are already linked as parent and subsidiary. It only
// reads.
func FindOperatorParents(ctx context.Context, g graph.Graph) ([]OperatorParent, error) {
	orgs, err := g.FindAssets(ctx, "Organization", time.Time{}, 0)
	if err != nil {
		return nil, err
	}
	var out []OperatorParent
	for _, op := range orgs {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		blocks := operatorBlocks(ctx, g, op)
		counts := map[string]int{}
		networks := map[string][]string{}
		withRegistrant := 0
		for _, b := range blocks {
			owners := b.owners()
			if len(owners) > 0 {
				withRegistrant++
			}
			for id := range owners {
				counts[id]++
				networks[id] = append(networks[id], b.label)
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
		// search merges, and a privacy service is no one's parent: not a
		// parent and its subsidiary
		if err != nil || sameOrgName(op, reg) || standIn(reg) {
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

// operatorBlock is one of the networks an organization operates, with the
// registry's records of it.
type operatorBlock struct {
	label   string
	records []operatorRecord
}

// operatorRecord is one registry record of an operator's network: the
// organizations it names as registrant, the operator itself left out, and
// the contact records it names (abuse, administrative, technical).
type operatorRecord struct {
	registrants []string
	contacts    []string
}

// owners is the set of registrant organizations of a block's records.
func (b operatorBlock) owners() map[string]bool {
	out := map[string]bool{}
	for _, r := range b.records {
		for _, id := range r.registrants {
			out[id] = true
		}
	}
	return out
}

// readRelations reads at most max of an asset's relations with a label in
// one direction, none on an error.
func readRelations(ctx context.Context, g graph.Graph, id, dir, label string, max int) []graph.Relation {
	edges, _, err := graph.ReadEdges(ctx, g, id, dir, label, max, func() bool { return true })
	if err != nil {
		return nil
	}
	return edges
}

// operatorBlocks reads the networks an organization operates
// (Netblock --provider--> Organization), at most operatorMaxBlocks, and
// each one's registry records (Netblock --registration--> IPNetRecord):
// the organizations a record's registrant names (--registrant_contact-->
// ContactRecord --organization--> Organization) and its other contacts.
// An organization operating fewer than operatorMinBlocks networks gives
// none.
func operatorBlocks(ctx context.Context, g graph.Graph, op graph.Asset) []operatorBlock {
	provided := readRelations(ctx, g, op.ID, "in", "provider", operatorMaxBlocks)
	if len(provided) < operatorMinBlocks {
		return nil
	}
	var out []operatorBlock
	for _, p := range provided {
		if ctx.Err() != nil {
			return out
		}
		block, err := g.GetAsset(ctx, p.FromID)
		if err != nil || block.Type != "Netblock" {
			continue
		}
		b := operatorBlock{label: graph.AssetLabel(block)}
		for _, reg := range readRelations(ctx, g, block.ID, "out", "registration", 5) {
			var r operatorRecord
			for _, rt := range readRelations(ctx, g, reg.ToID, "out", "registrant_contact", 5) {
				for _, o := range readRelations(ctx, g, rt.ToID, "out", "organization", 5) {
					if o.ToID != op.ID {
						r.registrants = append(r.registrants, o.ToID)
					}
				}
			}
			for _, label := range registryContactLabels {
				for _, c := range readRelations(ctx, g, reg.ToID, "out", label, 5) {
					r.contacts = append(r.contacts, c.ToID)
				}
			}
			b.records = append(b.records, r)
		}
		out = append(out, b)
	}
	return out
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
