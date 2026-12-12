// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// Owner bases: how an owner was found when it is not along a registration
// or another relationship control passes over.
const (
	// BasisProviderRange is a cloud or CDN provider that publishes the
	// block in its own IP-range feed: it holds the address space, though not
	// what its tenants run there.
	BasisProviderRange = "provider_range"
)

// Owner lookups: the registration an owner lookup reads (OwnerLookup).
const (
	LookupDomain   = "domain"
	LookupNetblock = "netblock"
	LookupASN      = "asn"
)

// AssetHost is who hosts or runs an asset, apart from who owns it: the
// holder of the address space a name resolves into or a service listens
// on, and the operator of the network announcing it.
type AssetHost struct {
	Org graph.Asset `json:"org"`
	// Role is what the organization is to the asset: "address space",
	// "network" or "cloud provider".
	Role string `json:"role"`
	// Via is the asset it is reached through, as shown to people.
	Via string `json:"via"`
}

// OwnerLookup is the registration that, once read, would name an asset's
// owner: a domain's, an address block's or an AS number's.
type OwnerLookup struct {
	Kind    string `json:"kind"`
	Value   string `json:"value"`
	AssetID string `json:"asset_id,omitempty"`
}

// Hosting is what is known about an asset beyond its owners: who hosts or
// runs it, and, for an asset with no owner, what is missing and the lookup
// that would find one.
type Hosting struct {
	Hosts   []AssetHost  `json:"hosts,omitempty"`
	Missing string       `json:"missing,omitempty"`
	Lookup  *OwnerLookup `json:"lookup,omitempty"`
}

// maxHostVia bounds the addresses or blocks read for one asset's hosts.
const maxHostVia = 4

// providerOwners finds, for an address or a block with no owner, the cloud
// or CDN provider that publishes the block in its own IP-range feed
// (Netblock --provider--> Organization): it holds the address space.
func providerOwners(ctx context.Context, g graph.Graph, a graph.Asset) []AssetOwner {
	var blocks []graph.Relation
	switch a.Type {
	case "Netblock":
		blocks = []graph.Relation{{ToID: a.ID}}
	case "IPAddress":
		in, err := g.Edges(ctx, a.ID, "in", "contains", time.Time{})
		if err != nil {
			return nil
		}
		blocks = in
	default:
		return nil
	}

	var out []AssetOwner
	for i, b := range blocks {
		if i >= maxHostVia {
			break
		}
		blockID := b.ToID
		var path []graph.WitnessEdge
		if a.Type == "IPAddress" {
			blockID = b.FromID
			path = append(path, graph.WitnessEdge{EdgeID: b.ID, Label: "contains", RelationType: b.Type,
				FromID: b.FromID, FromType: "Netblock", ToID: a.ID, ToType: a.Type, To: graph.AssetLabel(a)})
		}
		provs, err := g.Edges(ctx, blockID, "out", "provider", time.Time{})
		if err != nil {
			continue
		}
		for _, p := range provs {
			o, err := g.GetAsset(ctx, p.ToID)
			if err != nil || o.Type != "Organization" ||
				slices.ContainsFunc(out, func(x AssetOwner) bool { return x.Org.ID == o.ID }) {
				continue
			}
			w := append(append([]graph.WitnessEdge{}, path...), graph.WitnessEdge{EdgeID: p.ID, Label: "provider",
				RelationType: p.Type, FromID: blockID, FromType: "Netblock", ToID: o.ID, ToType: "Organization",
				To: graph.AssetLabel(o)})
			out = append(out, AssetOwner{Org: o, Path: w, Basis: BasisProviderRange})
		}
	}
	return out
}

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

// HostingOf finds who hosts or runs an asset and, when it has no owner,
// what is missing and the lookup that would find one. own is the asset's
// ownership (OwnersOf).
func HostingOf(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, a graph.Asset,
	own Ownership) Hosting {
	var out Hosting
	if own.Self {
		return out
	}

	// what the asset is hosted on: addresses, and the blocks holding them
	addrs, names := hostAddresses(ctx, g, a)
	through := append([]graph.Asset{}, addrs...)
	if a.Type == "IPAddress" || a.Type == "Netblock" {
		through = append(through, a)
	}

	var related []graph.Asset
	via := map[string]string{}
	for _, t := range through {
		for _, as := range announcingSystems(ctx, g, t) {
			related = append(related, as)
			via[as.ID] = "AS" + as.Key + " announcing " + graph.AssetLabel(t)
		}
		if t.ID != a.ID {
			related = append(related, t)
			via[t.ID] = graph.AssetLabel(t)
		}
	}
	if len(related) > 0 {
		if owners, err := OwnersOf(ctx, g, schema, related, LensLimits{}); err == nil {
			for _, r := range related {
				if len(owners[r.ID].Owners) == 0 {
					// an address or block with a narrower record of its own
					// on its blocks: the wider block's holder holds the space
					for _, o := range coveringOwners(ctx, g, schema, r) {
						out.addHost(o.Org, "address space", coveringVia(o, r), own)
					}
				}
				for _, o := range owners[r.ID].Owners {
					if o.StandIn {
						continue
					}
					role := "address space"
					switch {
					case r.Type == "AutonomousSystem":
						role = "network"
					case o.Basis == BasisProviderRange:
						role = "cloud provider"
					}
					out.addHost(o.Org, role, via[r.ID], own)
				}
			}
		}
	}

	if len(own.Owners) == 0 {
		out.Missing, out.Lookup = missingOwner(ctx, g, a, names)
		if a.Type == "IPAddress" || a.Type == "Netblock" {
			state, block := ownRecord(ctx, g, a)
			if state != recordNone {
				for _, o := range coveringOwners(ctx, g, schema, a) {
					out.addHost(o.Org, "address space", coveringVia(o, a), own)
				}
			}
			cidr := graph.ContentString(block, "cidr")
			switch state {
			case recordNameless:
				out.Missing = fmt.Sprintf("The registration of %s names no organization: it may be a "+
					"customer's, whose name the record leaves out.", cidr)
				out.Lookup = nil
			case recordPending:
				out.Missing = fmt.Sprintf("The registration of %s has not been looked up yet.", cidr)
				out.Lookup = &OwnerLookup{Kind: LookupNetblock, Value: cidr, AssetID: block.ID}
			}
		}
	}
	return out
}

// coveringVia is the wider block a covering owner was found through.
func coveringVia(o AssetOwner, a graph.Asset) string {
	if len(o.Path) > 0 && o.Path[0].Label == "inside" {
		return o.Path[0].To + ", holding " + graph.AssetLabel(a)
	}
	return graph.AssetLabel(a)
}

// addHost adds a host once, leaving out the asset's own owners.
func (h *Hosting) addHost(org graph.Asset, role, via string, own Ownership) {
	if slices.ContainsFunc(own.Owners, func(o AssetOwner) bool { return o.Org.ID == org.ID && role != "network" }) {
		return
	}
	for _, x := range h.Hosts {
		if x.Org.ID == org.ID && x.Role == role {
			return
		}
	}
	h.Hosts = append(h.Hosts, AssetHost{Org: org, Role: role, Via: via})
}

// hostAddresses are the addresses an asset is hosted on, read at most
// maxHostVia deep: a name's (through one alias), a URL's host's, a
// service's; and the names read on the way, for the owner lookup.
func hostAddresses(ctx context.Context, g graph.Graph, a graph.Asset) ([]graph.Asset, []graph.Asset) {
	var names []graph.Asset
	switch a.Type {
	case "FQDN":
		names = append(names, a)
	case "URL":
		if doms, err := g.Edges(ctx, a.ID, "out", "domain", time.Time{}); err == nil {
			for _, d := range doms {
				if fq, err := g.GetAsset(ctx, d.ToID); err == nil {
					names = append(names, fq)
				}
			}
		}
	case "Service":
		var addrs []graph.Asset
		if in, err := g.Edges(ctx, a.ID, "in", "port", time.Time{}); err == nil {
			for _, p := range in {
				from, err := g.GetAsset(ctx, p.FromID)
				if err != nil {
					continue
				}
				switch from.Type {
				case "IPAddress":
					addrs = append(addrs, from)
				case "FQDN":
					names = append(names, from)
				}
			}
		}
		for _, n := range names {
			addrs = append(addrs, resolveAddresses(ctx, g, n)...)
		}
		return firstAssets(addrs, maxHostVia), names
	}

	var addrs []graph.Asset
	for _, n := range names {
		addrs = append(addrs, resolveAddresses(ctx, g, n)...)
	}
	return firstAssets(addrs, maxHostVia), names
}

// resolveAddresses are the addresses a name's DNS records point at,
// directly or through one alias.
func resolveAddresses(ctx context.Context, g graph.Graph, n graph.Asset) []graph.Asset {
	var out []graph.Asset
	recs, err := g.Edges(ctx, n.ID, "out", "dns_record", time.Time{})
	if err != nil {
		return nil
	}
	for _, r := range recs {
		to, err := g.GetAsset(ctx, r.ToID)
		if err != nil {
			continue
		}
		switch to.Type {
		case "IPAddress":
			out = append(out, to)
		case "FQDN":
			if more, err := g.Edges(ctx, to.ID, "out", "dns_record", time.Time{}); err == nil {
				for _, m := range more {
					if ip, err := g.GetAsset(ctx, m.ToID); err == nil && ip.Type == "IPAddress" {
						out = append(out, ip)
					}
				}
			}
		}
		if len(out) >= maxHostVia {
			break
		}
	}
	return out
}

// announcingSystems are the autonomous systems announcing the blocks that
// hold an address, or a block.
func announcingSystems(ctx context.Context, g graph.Graph, a graph.Asset) []graph.Asset {
	blocks := []string{a.ID}
	if a.Type == "IPAddress" {
		blocks = nil
		if in, err := g.Edges(ctx, a.ID, "in", "contains", time.Time{}); err == nil {
			for _, b := range in {
				blocks = append(blocks, b.FromID)
			}
		}
	}
	var out []graph.Asset
	for _, b := range blocks[:min(len(blocks), maxHostVia)] {
		ann, err := g.Edges(ctx, b, "in", "announces", time.Time{})
		if err != nil {
			continue
		}
		for _, e := range ann {
			if as, err := g.GetAsset(ctx, e.FromID); err == nil && as.Type == "AutonomousSystem" &&
				!slices.ContainsFunc(out, func(x graph.Asset) bool { return x.ID == as.ID }) {
				out = append(out, as)
			}
		}
	}
	return out
}

// missingOwner says what is missing for an asset with no owner, and the
// registration lookup that would find one.
func missingOwner(ctx context.Context, g graph.Graph, a graph.Asset, names []graph.Asset) (string,
	*OwnerLookup) {
	switch a.Type {
	case "FQDN", "URL", "DomainRecord":
		name := graph.FQDNName(a)
		if a.Type != "FQDN" && len(names) > 0 {
			name = graph.FQDNName(names[0])
		}
		if a.Type == "DomainRecord" {
			name = graph.ContentString(a, "domain")
		}
		apex := graph.RegisteredDomain(name)
		if apex == "" {
			return "Its name is not a registered domain's, so no registration names an owner.", nil
		}
		return fmt.Sprintf("No registration of %s that names its registrant is stored.", apex),
			&OwnerLookup{Kind: LookupDomain, Value: apex}
	case "IPAddress":
		blocks, _ := g.Edges(ctx, a.ID, "in", "contains", time.Time{})
		if len(blocks) == 0 {
			return "No address block holding it is stored, so no registration names an owner.",
				&OwnerLookup{Kind: LookupNetblock, Value: graph.ContentString(a, "address"), AssetID: a.ID}
		}
		b, err := g.GetAsset(ctx, blocks[0].FromID)
		if err != nil {
			return "", nil
		}
		cidr := graph.ContentString(b, "cidr")
		return fmt.Sprintf("No registration of the block holding it (%s) is stored.", cidr),
			&OwnerLookup{Kind: LookupNetblock, Value: cidr, AssetID: b.ID}
	case "Netblock":
		cidr := graph.ContentString(a, "cidr")
		return fmt.Sprintf("No registration of %s is stored.", cidr),
			&OwnerLookup{Kind: LookupNetblock, Value: cidr, AssetID: a.ID}
	case "AutonomousSystem":
		return fmt.Sprintf("No registration of AS%s is stored.", a.Key),
			&OwnerLookup{Kind: LookupASN, Value: a.Key, AssetID: a.ID}
	case "Service", "TLSCertificate":
		return "It is owned by whoever owns the name or address it is on, and that has no owner yet.", nil
	}
	return "", nil
}

func firstAssets(list []graph.Asset, n int) []graph.Asset {
	var out []graph.Asset
	for _, a := range list {
		if len(out) == n {
			break
		}
		if !slices.ContainsFunc(out, func(x graph.Asset) bool { return x.ID == a.ID }) {
			out = append(out, a)
		}
	}
	return out
}
