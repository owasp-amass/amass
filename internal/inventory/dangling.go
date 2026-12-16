// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"net/netip"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/export"
)

// InRange says whether an address is in a cloud provider's published
// ranges, and where (its region and service, as the provider names them).
type InRange func(netip.Addr) (where string, ok bool)

// Dangling finds the addresses the subject's names point at that are in
// a cloud provider's published ranges and that account, the inventory
// read from the provider (File.Owned), does not hold: an address the
// account released, or never held, that the provider may give to anyone
// next, who then receives the names' traffic. Only names seen in the time
// compared count. Each is an unknown_to_inventory address with the reason
// dangling_address, the names that point at it as what Amass says, and
// where in the provider's ranges it is as what the inventory says. The
// subject may hold the address in another account of the same provider:
// each account is read on its own.
func Dangling(account File, held Held, inRange InRange, opt Options) []export.Difference {
	if inRange == nil || !account.Owned {
		return nil
	}
	ownAddrs := map[netip.Addr]bool{}
	var ownNets []netip.Prefix
	for _, it := range account.Items {
		switch it.Kind {
		case Address:
			if a, err := netip.ParseAddr(it.Key); err == nil {
				ownAddrs[a.Unmap()] = true
			}
		case Network:
			if p, err := netip.ParsePrefix(it.Key); err == nil {
				ownNets = append(ownNets, p.Masked())
			}
		}
	}
	holds := func(a netip.Addr) bool {
		if ownAddrs[a] {
			return true
		}
		for _, p := range ownNets {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}

	names := map[netip.Addr][]string{}
	where := map[netip.Addr]string{}
	for _, it := range held.Items {
		if it.Kind != Name || (!opt.Since.IsZero() && !it.LastSeen.IsZero() && it.LastSeen.Before(opt.Since)) {
			continue
		}
		for _, key := range it.Addresses {
			a, err := netip.ParseAddr(key)
			if err != nil {
				continue
			}
			a = a.Unmap()
			if holds(a) {
				continue
			}
			w, ok := inRange(a)
			if !ok {
				continue
			}
			names[a] = append(names[a], it.Key)
			where[a] = w
		}
	}

	ids := map[string]Item{}
	for _, it := range held.Items {
		if it.Kind == Address {
			ids[it.Key] = it
		}
	}
	out := make([]export.Difference, 0, len(names))
	for a, ns := range names {
		sort.Strings(ns)
		d := export.Difference{Schema: export.DifferenceSchema, Difference: export.DifferenceUnknown,
			Reason: export.ReasonDangling, Kind: string(Address), Asset: a.String(),
			Inventory: strings.TrimSpace("not held; in the provider's ranges " + where[a]),
			Amass:     strings.Join(ns, " ")}
		if h, ok := ids[a.String()]; ok {
			d.AssetType, d.AssetID, d.LastSeen = h.Type, h.ID, stamp(h.LastSeen)
		}
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Asset < out[j].Asset })
	return out
}
