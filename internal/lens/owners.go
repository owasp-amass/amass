// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"errors"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// AssetOwner is an organization that controls an asset, with the
// relationships from the asset that lead to it.
type AssetOwner struct {
	Org  graph.Asset         `json:"org"`
	Path []graph.WitnessEdge `json:"path"`
	// StandIn marks a registration privacy service or a placeholder: the
	// registrant of record, which stands for many unrelated registrants, and
	// not the owner.
	StandIn bool `json:"stand_in,omitempty"`
	// Basis says how the owner was found when it is not along the
	// relationships control passes over: BasisProviderRange.
	Basis string `json:"basis,omitempty"`
}

// Ownership is what the owner search found for one asset.
type Ownership struct {
	Owners []AssetOwner `json:"owners,omitempty"`
	// Self marks an organization: it is its own owner.
	Self bool `json:"self,omitempty"`
	// Undetermined marks a search the limits stopped, with paths left,
	// before it found an owner.
	Undetermined bool `json:"undetermined,omitempty"`
}

// OwnersOf finds the organizations that control each asset, the way the
// lenses find an asset's controller: from the asset along the relationships
// control passes over, to the closest organizations. The searches run
// together, a round of every search in one read. An organization is its own
// owner.
func OwnersOf(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, assets []graph.Asset,
	limits LensLimits) (map[string]Ownership, error) {
	return ownersOf(ctx, g, schema, assets, limits, true)
}

// ownersOf is OwnersOf; covering looks, for an address or block left with no
// owner, for the owner of a stored block holding it.
func ownersOf(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, assets []graph.Asset,
	limits LensLimits, covering bool) (map[string]Ownership, error) {
	out := map[string]Ownership{}
	if len(assets) == 0 {
		return out, nil
	}
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	meaning := graph.MeaningsOf(schema)
	if schema == nil || meaning == nil {
		return nil, errors.New("finding owners requires relationship semantics")
	}
	bounded, ok := g.(graph.BoundedGraph)
	if !ok {
		return nil, errors.New("bounded graph reader required")
	}

	w := newLensWalker(ctx, g, bounded, meaning, schema.Relations(), assets[0],
		&ThirdPartyReport{FootprintTypes: map[string]int{}})
	w.limit(limits)
	var search []graph.Asset
	for _, a := range assets {
		w.assets[a.ID] = a
		if a.Type == "Organization" {
			out[a.ID] = Ownership{Self: true}
			continue
		}
		search = append(search, a)
	}
	if err := w.resolveControllers(search, nil); err != nil {
		return nil, err
	}

	fallbacks := 0
	for _, a := range search {
		c := w.controllers[a.ID]
		o := Ownership{Undetermined: c.undetermined}
		for _, org := range c.orgs {
			o.Owners = append(o.Owners, AssetOwner{Org: org, Path: c.witness(org.ID, w.assets), StandIn: standIn(org)})
		}
		// an address or block with no registration on record, in a cloud or
		// CDN provider's published ranges: the provider holds the space
		if len(o.Owners) == 0 {
			if p := providerOwners(ctx, g, a); len(p) > 0 {
				o.Owners, o.Undetermined = p, false
			}
		}
		// one with none at all, held by a wider block stored with an owner
		// (a block is often stored as routed, inside the allocation its
		// registration covers),
		// only with nothing narrower on record: a narrower record, even one
		// naming nobody, may be a customer's
		if len(o.Owners) == 0 && covering && fallbacks < maxCoveringSearches {
			fallbacks++
			if state, _ := ownRecord(ctx, g, a); state == recordNone {
				if p := coveringOwners(ctx, g, schema, a); len(p) > 0 {
					o.Owners, o.Undetermined = p, false
				}
			}
		}
		out[a.ID] = o
	}
	return out, nil
}
