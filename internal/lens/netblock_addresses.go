// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"net/netip"

	"github.com/owasp-amass/amass/v6/internal/graph"
)

// netRangeAddresses bounds the stored addresses one range read of a
// netblock returns, and rangeMaxReads the range reads of one netblock: with
// a read for each half of a range that holds more, they bring a few hundred
// thousand addresses.
const (
	netRangeAddresses = 1000
	rangeMaxReads     = 1000
)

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
// by range.
func rangeAddresses(ctx context.Context, g graph.Graph, prefix netip.Prefix) []string {
	found, _ := storedInRange(ctx, g, prefix)
	var ids []string
	for _, a := range found.addresses {
		ids = append(ids, a.ID)
	}
	return ids
}

// rangeContents are the stored addresses inside a prefix. Partial is set
// when it holds more than rangeMaxReads reads bring.
type rangeContents struct {
	addresses []graph.Asset
	reads     int
	partial   bool
}

// storedInRange reads every stored address inside prefix. One read returns
// at most netRangeAddresses, so a range that holds more is read again by
// halves. What it found is shared with the lenses that ask next
// (graph.Remembered), which must not change it. A graph that cannot search
// by range gives graph.ErrUnsupported.
func storedInRange(ctx context.Context, g graph.Graph, prefix netip.Prefix) (rangeContents, error) {
	rr, ok := g.(graph.RangeReader)
	if !ok || !prefix.IsValid() {
		return rangeContents{}, graph.ErrUnsupported
	}

	prefix = prefix.Masked()
	return graph.Remembered(ctx, g, "addresses in "+prefix.String(), func() (rangeContents, bool, error) {
		var out rangeContents
		seen := map[string]bool{}
		queue := []netip.Prefix{prefix}
		for len(queue) > 0 {
			if out.reads == rangeMaxReads {
				out.partial = true
				break
			}

			p := queue[0]
			queue = queue[1:]
			out.reads++
			addrs, more, err := rr.AddressesInRange(ctx, p, netRangeAddresses)
			if err != nil {
				return out, false, err
			}
			for _, a := range addrs {
				if !seen[a.ID] {
					seen[a.ID] = true
					out.addresses = append(out.addresses, a)
				}
			}
			if lo, hi, ok := prefixHalves(p); more && ok {
				queue = append(queue, lo, hi)
			}
		}
		return out, !out.partial, nil
	})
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
