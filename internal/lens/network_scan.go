// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

type networkScan struct {
	w     *lensWalker
	d     dependencyScan
	owned map[string]graph.Asset
	nets  map[string]*OwnNetwork
	// prefixes are the parsed CIDRs of nets, by netblock ID.
	prefixes map[string]netip.Prefix
	// blockNames are the subject's names resolving into each own netblock.
	blockNames map[string]map[string]bool
	hosting    map[string]*HostingShare
	// blockParty caches the party holding a netblock outside the footprint.
	blockParty map[string]*HostingShare
	// hosted marks each party and name counted in hosting.
	hosted map[string]bool
	// counted marks the addresses counted in a netblock.
	counted map[string]bool
	// ownOrg is the stored organization holding the subject's own space,
	// when there is one (see ownOrganization).
	ownOrg graph.Asset
	// self is what the subject's own space is called (selfName).
	self string
	// foreign collects other domains' names on the subject's addresses.
	foreign     map[string]*ForeignNames
	foreignSeen map[string]bool
	// blockAS caches the autonomous system announcing each netblock.
	blockAS map[string]string
	// services are the services in each own netblock, by its ID: those
	// stored on its addresses and those of the names resolving into it,
	// since a probe stores a service on the name it reached it by.
	services map[string]map[string]bool
}

// service counts a service in an own netblock once.
func (n *networkScan) service(net *OwnNetwork, svc graph.Asset) {
	if n.services == nil {
		n.services = map[string]map[string]bool{}
	}
	if n.services[net.ID] == nil {
		n.services[net.ID] = map[string]bool{}
	}
	n.services[net.ID][svc.ID] = true
}

// nameServices counts in an own netblock the services stored on a name
// resolving into it.
func (n *networkScan) nameServices(name graph.Asset, net *OwnNetwork) error {
	steps, err := n.w.steps(name)
	if err != nil {
		return err
	}
	for _, s := range steps {
		if s.forward && s.other.Type == "Service" {
			n.service(net, s.other)
		}
	}
	return nil
}

func (n *networkScan) addNetwork(a graph.Asset) {
	cidr := graph.ContentString(a, "cidr")
	version := 4
	if p, err := netip.ParsePrefix(cidr); err == nil && p.Addr().Is6() {
		version = 6
	}
	n.nets[a.ID] = &OwnNetwork{CIDR: cidr, ID: a.ID, Version: version}
	if p, err := netip.ParsePrefix(cidr); err == nil {
		if n.prefixes == nil {
			n.prefixes = map[string]netip.Prefix{}
		}
		n.prefixes[a.ID] = p.Masked()
	}
}

// ownNetwork returns the subject's netblock an address is in: the netblock
// stored for it, or else the most specific of the subject's netblocks whose
// range holds it, since an address is not always linked to its netblock.
func (n *networkScan) ownNetwork(ip, block graph.Asset) *OwnNetwork {
	if net, ok := n.nets[block.ID]; ok && block.ID != "" {
		return net
	}
	addr, err := netip.ParseAddr(graph.ContentString(ip, "address"))
	if err != nil {
		return nil
	}

	var best *OwnNetwork
	bits := -1
	for id, p := range n.prefixes {
		if p.Contains(addr) && p.Bits() > bits {
			best, bits = n.nets[id], p.Bits()
		}
	}
	return best
}

// resolve records where a name is hosted. It follows the name's alias
// (CNAME) chain to the addresses stored for it; each is in one of the
// subject's netblocks or the network of the party holding it. An alias to
// a name with no stored address is hosted by whoever controls the target.
func (n *networkScan) resolve(name graph.Asset, out *NetworkReport) error {
	res, err := resolveName(n.w, name)
	if err != nil {
		return err
	}
	out.witness = append(out.witness, res.Witness...)

	switch {
	case len(res.Addresses) > 0:
		out.Resolved++
	case res.Aliased():
		out.Resolved++
		out.AliasOnly++
		target := res.Target(name)
		party, id, own, _, err := n.d.party(target)
		if err != nil {
			return err
		}
		if own {
			party = n.self
		} else if party == "" {
			party = vendorNameOf(graph.RegisteredDomain(graph.FQDNName(target)))
		}
		holder, holderID, err := n.holder(id, own)
		if err != nil {
			return err
		}
		n.share(party, id, own, "", "", "", name)
		n.path(out, HostingPath{Name: graph.FQDNName(name), Aliases: aliasNames(res), Party: party, Own: own,
			Holder: holder, HolderID: holderID})
	default:
		out.Unresolved++
	}
	if res.Aliased() {
		out.Aliased++
	}

	for _, addr := range res.Addresses {
		block, err := n.blockOf(addr)
		if err != nil {
			return err
		}
		if err := n.blockWitness(addr, block, out); err != nil {
			return err
		}
		if net := n.ownNetwork(addr, block); net != nil {
			if n.blockNames[net.ID] == nil {
				n.blockNames[net.ID] = map[string]bool{}
			}
			n.blockNames[net.ID][name.ID] = true
			if err := n.nameServices(name, net); err != nil {
				return err
			}
			n.share(n.self, n.ownOrg.ID, true, net.CIDR, "", "", name)
			n.path(out, HostingPath{Name: graph.FQDNName(name), Aliases: aliasNames(res),
				Address: graph.ContentString(addr, "address"), CIDR: net.CIDR, ASN: n.announcer(block),
				Party: n.self, Own: true, Holder: graph.AssetLabel(n.ownOrg), HolderID: n.ownOrg.ID})
			continue
		}
		if ip, err := netip.ParseAddr(graph.ContentString(addr, "address")); err == nil && reservedAddress(ip) {
			n.share(PrivateAddresses, "", false, graph.ContentString(block, "cidr"), "", "", name)
			n.path(out, HostingPath{Name: graph.FQDNName(name), Aliases: aliasNames(res),
				Address: graph.ContentString(addr, "address"), CIDR: graph.ContentString(block, "cidr"),
				Party: PrivateAddresses})
			continue
		}

		party, id, own, err := n.party(block, addr)
		if err != nil {
			return err
		}
		region, service := "", ""
		if !own && block.ID != "" {
			region, service = graph.CloudMeta(n.w.ctx, n.w.graph, block.ID)
		}
		holder, holderID, err := n.holder(id, own)
		if err != nil {
			return err
		}
		n.share(party, id, own, graph.ContentString(block, "cidr"), region, service, name)
		n.path(out, HostingPath{Name: graph.FQDNName(name), Aliases: aliasNames(res),
			Address: graph.ContentString(addr, "address"), CIDR: graph.ContentString(block, "cidr"),
			ASN: n.announcer(block), Party: party, Own: own, Region: region, Service: service,
			Holder: holder, HolderID: holderID})
	}
	return nil
}

// ownOrganization is the stored organization holding the subject's own
// space: the subject when it is an organization, else its one owning
// organization. With several owners, or none, it is none: which one holds
// the space is not known.
func ownOrganization(root graph.Asset, owners []graph.Asset) graph.Asset {
	if root.Type == "Organization" {
		return root
	}
	if len(owners) == 1 && owners[0].Type == "Organization" {
		return owners[0]
	}
	return graph.Asset{}
}

// selfName is what a report calls what is the subject's own, such as its
// name servers: the organization, else the domain it is about.
func selfName(root graph.Asset, owners []graph.Asset) string {
	if o := ownOrganization(root, owners); o.ID != "" {
		return graph.AssetLabel(o)
	}
	return graph.AssetLabel(root)
}

// holder is the stored Organization a party is, by the ID the party was
// found with: the subject's own organization for its own space. A party
// named by a registration record, a domain or a statement is none.
func (n *networkScan) holder(id string, own bool) (string, string, error) {
	if own {
		if n.ownOrg.ID == "" {
			return "", "", nil
		}
		return graph.AssetLabel(n.ownOrg), n.ownOrg.ID, nil
	}
	if id == "" {
		return "", "", nil
	}
	a, err := n.w.asset(id)
	if err != nil {
		return "", "", err
	}
	if a.Type != "Organization" {
		return "", "", nil
	}
	return graph.AssetLabel(a), a.ID, nil
}

// path keeps one way a name reaches its hosting, up to maxHostingPaths.
func (n *networkScan) path(out *NetworkReport, p HostingPath) {
	if len(out.Paths) < maxHostingPaths {
		out.Paths = append(out.Paths, p)
	}
}

// aliasNames are the names of a resolution's alias chain, in order.
func aliasNames(res resolution) []string {
	var out []string
	for _, a := range res.Aliases {
		out = append(out, graph.FQDNName(a))
	}
	return out
}

// announcer returns the autonomous system announcing a netblock
// (AutonomousSystem --announces--> Netblock), as "AS<number>", or "".
func (n *networkScan) announcer(block graph.Asset) string {
	if block.ID == "" {
		return ""
	}
	if n.blockAS == nil {
		n.blockAS = map[string]string{}
	}
	if as, ok := n.blockAS[block.ID]; ok {
		return as
	}

	as := ""
	if steps, err := n.w.steps(block); err == nil {
		for _, s := range steps {
			if !s.forward && s.other.Type == "AutonomousSystem" {
				if num := graph.ContentString(s.other, "number"); num != "" {
					as = "AS" + num
					break
				}
			}
		}
	}
	n.blockAS[block.ID] = as
	return as
}

// blockOf returns the netblock a stored address is in, or an empty asset:
// the netblock linked to it, or else the most specific stored netblock whose
// range holds it, when the graph can search by range.
func (n *networkScan) blockOf(ip graph.Asset) (graph.Asset, error) {
	steps, err := n.w.steps(ip)
	if err != nil {
		return graph.Asset{}, err
	}
	for _, s := range steps {
		if !s.forward && s.other.Type == "Netblock" {
			return s.other, nil
		}
	}

	return n.w.netblockByRange(ip)
}

// blockWitness adds the stored edge that puts an address in its netblock,
// when one is stored, to the report's witness.
func (n *networkScan) blockWitness(ip, block graph.Asset, out *NetworkReport) error {
	if block.ID == "" {
		return nil
	}
	steps, err := n.w.steps(ip)
	if err != nil {
		return err
	}
	for _, s := range steps {
		if !s.forward && s.other.ID == block.ID {
			out.witness = append(out.witness, WitnessOf(s.edge, ip, block))
			return nil
		}
	}
	return nil
}

// party names who holds a netblock outside the footprint, or the address
// itself when no netblock is stored for it.
func (n *networkScan) party(block, ip graph.Asset) (string, string, bool, error) {
	target := block
	if target.ID == "" {
		target = ip
	}
	if n.blockParty == nil {
		n.blockParty = map[string]*HostingShare{}
	}
	if h, ok := n.blockParty[target.ID]; ok {
		return h.Party, h.PartyID, h.Own, nil
	}

	name, id, own, _, err := n.d.party(target)
	if err != nil {
		return "", "", false, err
	}
	if name == "" && !own {
		name = UnattributedAddresses
	}
	if own {
		name = n.self
	}
	n.blockParty[target.ID] = &HostingShare{Party: name, PartyID: id, Own: own}
	return name, id, own, nil
}

// share counts name as hosted by party, once however many of its
// addresses the party holds.
func (n *networkScan) share(party, id string, own bool, cidr, region, service string, name graph.Asset) {
	h, ok := n.hosting[party]
	if !ok {
		h = &HostingShare{Party: party, PartyID: id}
		n.hosting[party] = h
	}
	h.Own = h.Own || own
	if cidr != "" {
		graph.AddUnique(&h.Networks, cidr)
	}
	if region != "" {
		graph.AddUnique(&h.Regions, region)
	}
	if service != "" {
		graph.AddUnique(&h.Services, service)
	}
	if n.hosted == nil {
		n.hosted = map[string]bool{}
	}
	if key := party + "\x00" + name.ID; !n.hosted[key] {
		n.hosted[key] = true
		h.Names++
		if len(h.Examples) < netHostingExamples {
			graph.AddUnique(&h.Examples, graph.FQDNName(name))
		}
	}
}

// contents counts the addresses stored inside one of the subject's
// netblocks, whoever's names they carry.
func (n *networkScan) contents(block graph.Asset) error {
	net, ok := n.nets[block.ID]
	if !ok {
		return nil
	}
	steps, err := n.w.steps(block)
	if err != nil {
		return err
	}

	dns := loadDNSRules()
	for _, s := range steps {
		if s.forward && slices.Contains(dns.AddressTypes, s.other.Type) {
			if err := n.address(s.other, net); err != nil {
				return err
			}
		}
	}

	return n.addressesInRange(block, net)
}

// netRangeAddresses bounds the stored addresses one range read of a
// netblock returns.
const netRangeAddresses = 1000

// addressesInRange counts the addresses stored inside one of the subject's
// netblocks that the netblock is not linked to, when the graph can search
// by range.
func (n *networkScan) addressesInRange(block graph.Asset, net *OwnNetwork) error {
	rr, ok := n.w.graph.(graph.RangeReader)
	prefix, known := n.prefixes[block.ID]
	if !ok || !known {
		return nil
	}
	if n.w.outOfReads() {
		n.w.truncate("database read limit")
		return nil
	}

	n.w.report.Reads++
	addrs, more, err := rr.AddressesInRange(n.w.ctx, prefix, netRangeAddresses)
	if errors.Is(err, graph.ErrUnsupported) {
		return nil
	}
	if err != nil {
		return err
	}

	for _, a := range addrs {
		if err := n.address(a, net); err != nil {
			return err
		}
	}
	if more {
		n.w.truncate(fmt.Sprintf("%s holds more than %d stored addresses", net.CIDR, netRangeAddresses))
	}

	return nil
}

// inside counts an address of the footprint in one of the subject's
// netblocks, when the netblock does not list it.
func (n *networkScan) inside(ip graph.Asset) error {
	if n.counted[ip.ID] {
		return nil
	}
	steps, err := n.w.steps(ip)
	if err != nil {
		return err
	}

	var block graph.Asset
	for _, s := range steps {
		if !s.forward && s.other.Type == "Netblock" {
			block = s.other
		}
	}
	if net := n.ownNetwork(ip, block); net != nil {
		return n.address(ip, net)
	}

	return nil
}

// address counts an address in net, the services stored on it and the
// names of other domains it carries.
func (n *networkScan) address(ip graph.Asset, net *OwnNetwork) error {
	if n.counted == nil {
		n.counted = map[string]bool{}
	}
	if n.counted[ip.ID] {
		return nil
	}
	n.counted[ip.ID] = true

	steps, err := n.w.steps(ip)
	if err != nil {
		return err
	}

	dns := loadDNSRules()
	net.Addresses++
	for _, s := range steps {
		switch {
		case s.forward && s.other.Type == "Service":
			n.service(net, s.other)
		case s.purpose == dns.DNSPurpose && s.other.Type == "FQDN" &&
			(s.forward || slices.Contains(dns.AddressRecordLabels, s.edge.Label)):
			// An address record names it from the name's side; a pointer
			// record from the address's side. A name whose SPF record
			// authorizes the address does not resolve to it.
			n.foreignName(ip, s.other)
		}
	}

	return nil
}

// foreignName records name when it belongs to another domain than the
// subject's.
func (n *networkScan) foreignName(ip, name graph.Asset) {
	host := graph.FQDNName(name)
	domain := graph.RegisteredDomain(host)
	if domain == "" || n.d.ownDomains[domain] || reverseZone(domain) || reservedName(host) {
		return
	}
	if _, mine := n.owned[name.ID]; mine {
		return
	}
	if n.foreign == nil {
		n.foreign, n.foreignSeen = map[string]*ForeignNames{}, map[string]bool{}
	}
	f, ok := n.foreign[domain]
	if !ok {
		f = &ForeignNames{Domain: domain}
		n.foreign[domain] = f
	}
	if len(f.Addresses) < netHostingExamples {
		graph.AddUnique(&f.Addresses, graph.ContentString(ip, "address"))
	}
	if !n.foreignSeen[name.ID] {
		n.foreignSeen[name.ID] = true
		f.Names++
		if len(f.Examples) < netHostingExamples {
			graph.AddUnique(&f.Examples, host)
		}
	}
}

// autonomousSystem records an AS the subject holds and the prefixes it
// announces.
func (n *networkScan) autonomousSystem(as graph.Asset, out *NetworkReport) error {
	steps, err := n.w.steps(as)
	if err != nil {
		return err
	}

	o := OwnAS{Number: "AS" + strings.TrimPrefix(strings.ToUpper(graph.AssetLabel(as)), "AS"), ID: as.ID}
	for _, s := range steps {
		if !s.forward {
			continue
		}
		switch {
		case s.other.Type == "Netblock":
			cidr := graph.ContentString(s.other, "cidr")
			graph.AddUnique(&o.Announces, cidr)
			if net, ok := n.nets[s.other.ID]; ok {
				graph.AddUnique(&net.Announced, o.Number)
			} else {
				graph.AddUnique(&o.Foreign, cidr)
			}
		case s.attr == graph.AttrSameSubject && o.Name == "":
			o.Name = graph.ContentString(s.other, "name")
		}
	}
	sort.Strings(o.Announces)
	sort.Strings(o.Foreign)
	out.ASNs = append(out.ASNs, o)
	return nil
}
