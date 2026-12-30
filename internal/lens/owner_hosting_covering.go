// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// BasisCoveringBlock is the owner of a stored block holding the address or
// block, which has none of its own.
const BasisCoveringBlock = "covering_block"

// maxCoveringSearches bounds the covering-block searches of one OwnersOf.
const maxCoveringSearches = 50

// coveringLengths are the prefix lengths a block holding an address or a
// block is looked for at, narrowest first: the lengths registries allocate
// and routes are announced at.
var (
	coveringLengths4 = []int{24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9, 8}
	coveringLengths6 = []int{64, 56, 48, 44, 40, 36, 32, 29, 28, 24, 20, 16}
)

// coveringOwners finds, for an address or a block with no owner, the owners
// of the narrowest stored block holding it that has one.
func coveringOwners(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, a graph.Asset) []AssetOwner {
	resolver, ok := g.(graph.AssetResolver)
	if !ok {
		return nil
	}
	var addr netip.Addr
	bits := 0
	switch a.Type {
	case "IPAddress":
		ip, err := netip.ParseAddr(graph.ContentString(a, "address"))
		if err != nil {
			return nil
		}
		addr, bits = ip, ip.BitLen()
	case "Netblock":
		p, err := netip.ParsePrefix(graph.ContentString(a, "cidr"))
		if err != nil {
			return nil
		}
		addr, bits = p.Addr(), p.Bits()
	default:
		return nil
	}
	lengths := coveringLengths4
	if addr.Is6() {
		lengths = coveringLengths6
	}
	for _, l := range lengths {
		if l >= bits {
			continue
		}
		p, err := addr.Prefix(l)
		if err != nil {
			continue
		}
		res, err := resolver.ResolveAsset(ctx, graph.AssetSelector{Type: "Netblock", Field: "cidr",
			Value: p.String()}, 1)
		if err != nil || len(res.Candidates) == 0 {
			continue
		}
		block := res.Candidates[0].Asset
		owners, err := ownersOf(ctx, g, schema, []graph.Asset{block}, LensLimits{}, false)
		if err != nil || len(owners[block.ID].Owners) == 0 {
			continue
		}
		inside := graph.WitnessEdge{Label: "inside", FromID: a.ID, FromType: a.Type, From: graph.AssetLabel(a),
			ToID: block.ID, ToType: "Netblock", To: p.String()}
		var out []AssetOwner
		for _, o := range owners[block.ID].Owners {
			o.Path = append([]graph.WitnessEdge{inside}, o.Path...)
			if o.Basis == "" {
				o.Basis = BasisCoveringBlock
			}
			out = append(out, o)
		}
		return out
	}
	return nil
}

// What is on record of an address's or a block's own registration, when it
// has no owner (ownRecord).
const (
	// recordNone: its blocks were looked up and the registry holds nothing
	// narrower, or no block holding it is stored; a wider block's holder is
	// its owner.
	recordNone = ""
	// recordNameless: a registration of its own is on record but names no
	// organization, such as a customer's whose name the record leaves out.
	recordNameless = "nameless"
	// recordPending: a block of its own was never answered by the registry.
	recordPending = "pending"
)

// rdapMonitors are the last_monitored values the RDAP plugin leaves on a
// block the registry answered about.
var rdapMonitors = []string{"RDAP", "RDAP-Owner-Pass"}

// ownRecord says what is on record of the registration of an address's
// blocks, or a block's own, and the block it concerns. Only with nothing
// narrower on record does a wider block's holder own the asset: a narrower
// record, even one naming nobody, may be a customer's.
func ownRecord(ctx context.Context, g graph.Graph, a graph.Asset) (string, graph.Asset) {
	var blocks []graph.Asset
	switch a.Type {
	case "Netblock":
		blocks = []graph.Asset{a}
	case "IPAddress":
		in, err := g.Edges(ctx, a.ID, "in", "contains", time.Time{})
		if err != nil {
			return recordPending, graph.Asset{}
		}
		for _, r := range in {
			if len(blocks) >= maxHostVia {
				break
			}
			if b, err := g.GetAsset(ctx, r.FromID); err == nil && b.Type == "Netblock" {
				blocks = append(blocks, b)
			}
		}
	default:
		return recordNone, graph.Asset{}
	}
	for _, b := range blocks {
		if regs, err := g.Edges(ctx, b.ID, "out", "registration", time.Time{}); err == nil && len(regs) > 0 {
			return recordNameless, b
		}
	}
	for _, b := range blocks {
		ev, err := g.Evidence(ctx, b.ID, 100)
		if err != nil || !slices.ContainsFunc(propertyValues(ev, "last_monitored"), func(v string) bool {
			return slices.Contains(rdapMonitors, v)
		}) {
			return recordPending, b
		}
	}
	return recordNone, graph.Asset{}
}

// coveringVia is the wider block a covering owner was found through.
func coveringVia(o AssetOwner, a graph.Asset) string {
	if len(o.Path) > 0 && o.Path[0].Label == "inside" {
		return o.Path[0].To + ", holding " + graph.AssetLabel(a)
	}
	return graph.AssetLabel(a)
}
