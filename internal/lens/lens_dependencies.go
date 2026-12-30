// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"errors"
	"net/netip"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/semantics"
)

// dependencyScan finds the outside parties that controlled assets depend
// on. Every rule comes from the Open Asset Model:
//   - a third_party edge marked as a vendor names a dependency directly;
//   - an infrastructure edge names a dependency on the asset it reaches,
//     whose own vendor third_party edges are dependencies too (a service's
//     provider and software);
//   - a shared edge into a controlled asset (a certificate listing a
//     controlled name) is not a dependency itself, but its vendor
//     third_party edges are (the certificate's issuer).
//
// The party behind a dependency is whoever controls it (see party).
type dependencyScan struct {
	w          *lensWalker
	owned      map[string]graph.Asset
	ownDomains map[string]bool
	// ownNets are the footprint's netblocks: an address in one is
	// controlled even when no stored relationship says so.
	ownNets []netip.Prefix
	vendors vendorSet
	// self names the subject in table cells it controls.
	self string
	// pending are the dependencies scan found, until resolve records them.
	pending *[]dependency
}

// dependency is a vendor dependency scan found: s.other is a vendor of cur,
// reached by a step from from (cur, or an intermediate asset reached
// through prefix).
type dependency struct {
	cur, from graph.Asset
	s         step
	via       string
	prefix    []graph.WitnessEdge
}

// dependencyBatch is how many found dependencies resolve searches for the
// controllers of together.
const dependencyBatch = 1000

func (d dependencyScan) scan(cur graph.Asset) error {
	steps, err := d.w.steps(cur)
	if err != nil {
		return err
	}
	for _, s := range steps {
		if _, mine := d.owned[s.other.ID]; mine {
			continue
		}

		via := cur.Type + " " + s.edge.Label
		hop := []graph.WitnessEdge{WitnessOf(s.edge, cur, s.other)}
		switch {
		case s.attr == graph.AttrThirdParty && s.forward && s.vendor:
			d.depend(cur, cur, s, via, nil)
		case s.attr == graph.AttrInfrastructure && s.forward:
			d.depend(cur, cur, s, via, nil)
			if err := d.through(cur, s.other, via, hop); err != nil {
				return err
			}
		case s.attr == graph.AttrShared && !s.forward:
			if err := d.through(cur, s.other, s.other.Type, hop); err != nil {
				return err
			}
		}
	}

	return nil
}

// through records the vendor dependencies of an intermediate asset on
// behalf of the controlled asset cur.
func (d dependencyScan) through(cur, mid graph.Asset, via string, prefix []graph.WitnessEdge) error {
	steps, err := d.w.steps(mid)
	if err != nil {
		return err
	}
	for _, s := range steps {
		if _, mine := d.owned[s.other.ID]; mine || s.attr != graph.AttrThirdParty || !s.forward || !s.vendor {
			continue
		}
		d.depend(cur, mid, s, via+" "+mid.Type+" "+s.edge.Label, prefix)
	}

	return nil
}

// depend queues a dependency of cur for resolve.
func (d dependencyScan) depend(cur, from graph.Asset, s step, via string, prefix []graph.WitnessEdge) {
	*d.pending = append(*d.pending, dependency{cur: cur, from: from, s: s, via: via, prefix: prefix})
}

// queued is how many dependencies wait for resolve.
func (d dependencyScan) queued() int {
	return len(*d.pending)
}

// resolve records the party controlling each queued dependency as a vendor,
// searching for the controllers of all of them together, so one step read
// serves a round of every search.
func (d dependencyScan) resolve() error {
	pending := *d.pending
	*d.pending = nil
	others := make([]graph.Asset, 0, len(pending))
	for _, p := range pending {
		others = append(others, p.s.other)
	}
	if err := d.w.resolveControllers(others, d.owned); err != nil {
		return err
	}

	for _, p := range pending {
		name, id, own, witness, err := d.party(p.s.other)
		if err != nil {
			return err
		}
		if own || name == "" || name == PrivateAddresses {
			continue
		}

		chain := append(append(append([]graph.WitnessEdge(nil), p.prefix...), WitnessOf(p.s.edge, p.from, p.s.other)),
			witness...)
		kind := dependencyKind(p.s.purpose, p.s.other.Type)
		if k := vendorKindOf(p.s.edge.Label); k != "" && p.s.attr == graph.AttrThirdParty {
			kind = k
		}
		if id == "" && p.s.other.Type == "ContactRecord" && graph.DomainName.MatchString(name) {
			kind = loadLensRules().ContactMailboxKind
		}
		d.vendors.add(name, id, kind, p.via, p.cur, chain)
	}

	return nil
}

// party names whoever controls a: the closest Organization along
// ownerPass; otherwise the operator of a network carrying it (an incoming
// infrastructure edge with purpose network, such as an autonomous system
// announcing its netblock); otherwise the most registration-like asset
// reached. own is set when control leads back to the footprint.
func (d dependencyScan) party(a graph.Asset) (string, string, bool, []graph.WitnessEdge, error) {
	c, err := d.w.controllerOf(a, d.owned)
	if err != nil {
		return "", "", false, nil, err
	}
	if c.own {
		return "", "", true, c.witness(c.visited[len(c.visited)-1].ID, d.w.assets), nil
	}
	// a private or reserved range is no one's on the Internet: no
	// organization stands behind it, and it is no vendor
	if reservedAsset(a) {
		return PrivateAddresses, "", false, nil, nil
	}
	// A netblock a provider publishes as its own names that provider as the
	// operator, from the provider's authoritative range feed. This is the
	// cloud or CDN hosting the address, more precise than the block's
	// registrant (which may be any of the provider's legal entities), so it
	// is preferred over the registrant when stored.
	if org, from, s, ok, err := d.cloudProvider(c.visited); err != nil {
		return "", "", false, nil, err
	} else if ok {
		_, own := d.owned[org.ID]
		witness := append(c.witness(from.ID, d.w.assets), WitnessOf(s.edge, from, org))
		return graph.AssetLabel(org), org.ID, own, witness, nil
	}
	if org, ok := namedOrganization(c.nearest()); ok {
		_, own := d.owned[org.ID]
		return graph.AssetLabel(org), org.ID, own, c.witness(org.ID, d.w.assets), nil
	}
	for _, v := range c.visited {
		steps, err := d.w.steps(v)
		if err != nil {
			return "", "", false, nil, err
		}
		for _, s := range steps {
			if s.forward || s.attr != graph.AttrInfrastructure || s.purpose != "network" {
				continue
			}
			if _, mine := d.owned[s.other.ID]; mine {
				return "", "", true, nil, nil
			}

			oc, err := d.w.controllerOf(s.other, d.owned)
			if err != nil || oc.own {
				return "", "", oc.own, nil, err
			}

			base := append(c.witness(v.ID, d.w.assets), WitnessOf(s.edge, v, s.other))
			if org, ok := namedOrganization(oc.nearest()); ok {
				return graph.AssetLabel(org), org.ID, false, append(base, oc.witness(org.ID, d.w.assets)...), nil
			}

			name, id, own, best, err := d.fallbackName(oc.visited)
			return name, id, own, append(base, oc.witness(best, d.w.assets)...), err
		}
	}

	// An address stored with no netblock is the network's whose stored
	// range holds it, when the graph can search by range.
	if a.Type == "IPAddress" {
		block, err := d.w.netblockByRange(a)
		if err != nil {
			return "", "", false, nil, err
		}
		if block.ID != "" && block.ID != a.ID {
			if _, mine := d.owned[block.ID]; mine {
				return "", "", true, nil, nil
			}

			return d.party(block)
		}
	}

	name, id, own, best, err := d.fallbackName(c.visited)
	return name, id, own, c.witness(best, d.w.assets), err
}

// reservedAsset reports whether an address or a netblock is private,
// shared or otherwise reserved (reservedAddress).
func reservedAsset(a graph.Asset) bool {
	switch a.Type {
	case "IPAddress":
		ip, err := netip.ParseAddr(graph.ContentString(a, "address"))
		return err == nil && reservedAddress(ip)
	case "Netblock":
		p, err := netip.ParsePrefix(graph.ContentString(a, "cidr"))
		return err == nil && reservedAddress(p.Masked().Addr())
	}
	return false
}

// cloudProvider returns the cloud or CDN provider an address or netblock is
// published under, reached through a network-purpose provider edge into an
// Organization (the only infrastructure/network transition that targets an
// Organization), with the asset and step it was found on so the caller can
// witness it. It reads what a provider's own range feed recorded, not
// ownership.
func (d dependencyScan) cloudProvider(visited []graph.Asset) (graph.Asset, graph.Asset, step, bool, error) {
	for _, v := range visited {
		steps, err := d.w.steps(v)
		if err != nil {
			return graph.Asset{}, graph.Asset{}, step{}, false, err
		}
		for _, s := range steps {
			if s.forward && s.attr == graph.AttrInfrastructure && s.purpose == "network" &&
				s.other.Type == "Organization" {
				return s.other, v, s, true, nil
			}
		}
	}

	return graph.Asset{}, graph.Asset{}, step{}, false, nil
}

// netblockByRange returns the most specific stored netblock whose range
// holds an address, or an empty asset when none does or the graph cannot
// search by range. Each address is looked up once per lens run.
func (w *lensWalker) netblockByRange(ip graph.Asset) (graph.Asset, error) {
	if b, ok := w.rangeBlocks[ip.ID]; ok {
		return b, nil
	}

	rr, ok := w.graph.(graph.RangeReader)
	addr, err := netip.ParseAddr(graph.ContentString(ip, "address"))
	if !ok || err != nil {
		return graph.Asset{}, nil
	}
	if w.outOfReads() {
		w.truncate("database read limit")
		return graph.Asset{}, nil
	}

	w.report.Reads++
	blocks, err := rr.NetblocksContaining(w.ctx, addr, 1)
	if err != nil && !errors.Is(err, graph.ErrUnsupported) {
		return graph.Asset{}, err
	}

	var block graph.Asset
	if len(blocks) > 0 {
		block = blocks[0]
		w.assets[block.ID] = block
	}
	if w.rangeBlocks == nil {
		w.rangeBlocks = map[string]graph.Asset{}
	}

	w.rangeBlocks[ip.ID] = block
	return block, nil
}

// namedOrganization returns the closest organization whose name identifies
// someone. Organizations stored before a placeholder such as "domain admin"
// was refused are skipped, so the party is named by what lies behind them.
func namedOrganization(orgs []graph.Asset) (graph.Asset, bool) {
	for _, o := range orgs {
		if !semantics.IsPlaceholderOrganization(graph.AssetLabel(o)) {
			return o, true
		}
	}

	return graph.Asset{}, false
}
