// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"errors"
	"fmt"
	"slices"

	"github.com/owasp-amass/amass/v6/internal/graph"
)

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

// addressesInRange counts the addresses stored inside one of the subject's
// netblocks that the netblock is not linked to, when the graph can search
// by range.
func (n *networkScan) addressesInRange(block graph.Asset, net *OwnNetwork) error {
	prefix, known := n.prefixes[block.ID]
	if !known {
		return nil
	}
	if n.w.outOfReads() {
		n.w.truncate("database read limit")
		return nil
	}

	found, err := storedInRange(n.w.ctx, n.w.graph, prefix)
	if errors.Is(err, graph.ErrUnsupported) {
		return nil
	}
	if err != nil {
		return err
	}
	n.w.report.Reads += found.reads

	// the edges of those not counted yet are read a batch at a time
	var ask []graph.Asset
	for _, a := range found.addresses {
		if !n.counted[a.ID] {
			ask = append(ask, a)
		}
	}
	for batch := range slices.Chunk(ask, footprintBatch) {
		if n.w.outOfReads() {
			n.w.truncate("database read limit")
			return nil
		}
		ids := make([]string, 0, len(batch))
		for _, a := range batch {
			ids = append(ids, a.ID)
		}
		if err := n.w.prefetchEdges(ids); err != nil {
			return err
		}
		for _, a := range batch {
			if err := n.address(a, net); err != nil {
				return err
			}
		}
	}
	if found.partial {
		n.w.truncate(fmt.Sprintf("%s holds more than %d stored addresses", net.CIDR, len(found.addresses)))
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
