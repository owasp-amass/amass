// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"net/netip"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// rangeMaxReads bounds the range reads of one netblock's stored addresses.
const rangeMaxReads = 64

// netblockAddresses returns the IDs of a netblock's stored addresses:
// those it is linked to (Netblock --contains--> IPAddress), with that edge
// by address ID, and then those stored inside its range (cidr) with no
// such edge, when the graph can search by range. The engine links an
// address to its netblock when it works on the address, so an address
// outside the scope, such as one a candidate domain resolves to, is in the
// range without an edge.
func netblockAddresses(ctx context.Context, g graph.Graph, netblockID, cidr string) (map[string]graph.Relation,
	[]string) {
	contains := map[string]graph.Relation{}
	var addrIDs []string
	for _, e := range stepEdges(ctx, g, []string{netblockID}, true, "Netblock", "contains", "SimpleRelation",
		"IPAddress") {
		if _, ok := contains[e.ToID]; !ok {
			contains[e.ToID] = e
			addrIDs = append(addrIDs, e.ToID)
		}
	}

	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return contains, addrIDs
	}
	for _, id := range rangeAddresses(ctx, g, prefix) {
		if _, ok := contains[id]; !ok {
			addrIDs = append(addrIDs, id)
		}
	}
	return contains, addrIDs
}

// rangeAddresses returns the IDs of the stored addresses inside prefix,
// each once, whatever edges they have, or none when the graph cannot search
// by range. One read returns at most netRangeAddresses, so a range that
// holds more is read again by halves, in at most rangeMaxReads reads; a
// range larger than that allows is returned in part.
func rangeAddresses(ctx context.Context, g graph.Graph, prefix netip.Prefix) []string {
	rr, ok := g.(graph.RangeReader)
	if !ok || !prefix.IsValid() {
		return nil
	}

	var ids []string
	seen := map[string]bool{}
	queue := []netip.Prefix{prefix.Masked()}
	for reads := 0; len(queue) > 0 && reads < rangeMaxReads; reads++ {
		p := queue[0]
		queue = queue[1:]
		addrs, more, err := rr.AddressesInRange(ctx, p, netRangeAddresses)
		if err != nil {
			break
		}
		for _, a := range addrs {
			if !seen[a.ID] {
				seen[a.ID] = true
				ids = append(ids, a.ID)
			}
		}
		if lo, hi, ok := prefixHalves(p); more && ok {
			queue = append(queue, lo, hi)
		}
	}
	return ids
}

// prefixHalves splits a prefix into its lower and upper halves; ok is false
// for a single address, which has none.
func prefixHalves(p netip.Prefix) (lo, hi netip.Prefix, ok bool) {
	bits := p.Bits()
	if bits < 0 || bits >= p.Addr().BitLen() {
		return lo, hi, false
	}

	base := p.Masked().Addr()
	b := base.AsSlice()
	b[bits/8] |= 0x80 >> (bits % 8)
	upper, _ := netip.AddrFromSlice(b)
	return netip.PrefixFrom(base, bits+1), netip.PrefixFrom(upper, bits+1), true
}

// netblockWitness is the evidence that an address is in a registered
// netblock: the netblock's registration, and the netblock's edge to the
// address when one is stored. An address found by its range has none.
func netblockWitness(nb registeredNetblock, contains map[string]graph.Relation, addrID string) []graph.WitnessEdge {
	w := []graph.WitnessEdge{nb.reg}
	if c, ok := contains[addrID]; ok {
		w = append(w, witnessOf(c, "Netblock", "IPAddress"))
	}
	return w
}
