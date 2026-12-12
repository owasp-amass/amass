// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"net/netip"
	"sort"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/inventory"
)

type originsKey struct{}

// WithOrigins returns ctx asking the inventory for the autonomous system
// that announces each address and network it lists
// (InventoryReport.Origins), as a STIX bundle relates them. It costs
// database reads for each address and network, so an inventory that only
// lists assets does not ask.
func WithOrigins(ctx context.Context) context.Context {
	return context.WithValue(ctx, originsKey{}, true)
}

// origins finds the autonomous system that announces each address and
// network among the items: a network's by the announces relation that
// points at it, and an address's by the network that contains it (the
// most specific one stored as containing it, or else the most specific
// stored network whose range holds it). It stops, and says so, when the
// run is out of reads.
func (w *lensWalker) origins(items []inventory.Item) (map[string]string, error) {
	out := map[string]string{}
	// the number that announces a network, by the network's ID: "" for
	// none, so that each network is asked once
	announcer := map[string]string{}
	for _, it := range items {
		if it.Kind != inventory.Address && it.Kind != inventory.Network {
			continue
		}
		if err := w.ctx.Err(); err != nil {
			return out, err
		}
		if w.outOfReads() {
			w.truncate("database read limit")
			break
		}
		block := it.ID
		if it.Kind == inventory.Address {
			var err error
			if block, err = w.networkOf(it.ID); err != nil {
				return out, err
			}
		}
		if block == "" {
			continue
		}
		number, asked := announcer[block]
		if !asked {
			var err error
			if number, err = w.announcedBy(block); err != nil {
				return out, err
			}
			announcer[block] = number
		}
		if number != "" {
			out[it.Label], out[it.Key] = number, number
		}
	}
	return out, nil
}

// networkOf is the ID of the most specific network stored as containing
// an address, or of the most specific stored network whose range holds
// it; "" when there is none.
func (w *lensWalker) networkOf(id string) (string, error) {
	ip, err := w.asset(id)
	if err != nil {
		return "", err
	}
	w.report.Reads++
	edges, err := w.graph.Edges(w.ctx, id, "in", "contains", time.Time{})
	if err != nil {
		return "", err
	}
	best, bits := "", -1
	for _, e := range edges {
		block, err := w.asset(e.FromID)
		if err != nil {
			return "", err
		}
		if block.Type != "Netblock" {
			continue
		}
		if p, perr := netip.ParsePrefix(graph.ContentString(block, "cidr")); perr == nil && p.Bits() > bits {
			best, bits = block.ID, p.Bits()
		}
	}
	if best != "" {
		return best, nil
	}
	block, err := w.netblockByRange(ip)
	return block.ID, err
}

// announcedBy is the number of the autonomous system that announces a
// network, the lowest when several do; "" when none is stored.
func (w *lensWalker) announcedBy(block string) (string, error) {
	w.report.Reads++
	edges, err := w.graph.Edges(w.ctx, block, "in", "announces", time.Time{})
	if err != nil {
		return "", err
	}
	var numbers []string
	for _, e := range edges {
		as, err := w.asset(e.FromID)
		if err != nil {
			return "", err
		}
		if number := graph.ContentString(as, "number"); as.Type == "AutonomousSystem" && number != "" {
			numbers = append(numbers, number)
		}
	}
	if len(numbers) == 0 {
		return "", nil
	}
	sort.Slice(numbers, func(i, j int) bool {
		if len(numbers[i]) != len(numbers[j]) {
			return len(numbers[i]) < len(numbers[j])
		}
		return numbers[i] < numbers[j]
	})
	return numbers[0], nil
}
