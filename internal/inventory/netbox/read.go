// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package netbox

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"sort"

	"github.com/owasp-amass/amass/v5/internal/inventory"
)

// The lists read and written.
const (
	pathAddresses = "ipam/ip-addresses/"
	pathPrefixes  = "ipam/prefixes/"
	pathASNs      = "ipam/asns/"
	pathTags      = "extras/tags/"
)

// addressRecord is one address record of NetBox: there can be several of
// one address, in routing tables of their own.
type addressRecord struct {
	id      int
	dnsName string
	// global is whether the record is in the global table (no VRF).
	global bool
}

// Snapshot is what a NetBox instance holds of the kinds Amass compares.
type Snapshot struct {
	addresses map[string][]addressRecord
	prefixes  map[string]bool
	asns      map[string]bool
	// rows are the objects as an inventory's rows, with only the fields
	// an inventory compares.
	rows []map[string]string
}

// Read reads the instance's addresses, networks and autonomous systems. It
// only reads.
func (c *Client) Read(ctx context.Context) (*Snapshot, error) {
	s := &Snapshot{addresses: map[string][]addressRecord{}, prefixes: map[string]bool{}, asns: map[string]bool{}}
	addresses, err := c.list(ctx, pathAddresses, nil)
	if err != nil {
		return nil, err
	}
	for _, o := range addresses {
		key, ok := inventory.Key(inventory.Address, text(o["address"]))
		if !ok {
			continue
		}
		s.addresses[key] = append(s.addresses[key], addressRecord{id: id(o), dnsName: text(o["dns_name"]),
			global: o["vrf"] == nil})
		s.rows = append(s.rows, map[string]string{"address": text(o["address"]), "dns_name": text(o["dns_name"]),
			"status": text(o["status"]), "tenant": text(o["tenant"])})
	}
	prefixes, err := c.list(ctx, pathPrefixes, nil)
	if err != nil {
		return nil, err
	}
	for _, o := range prefixes {
		key, ok := inventory.Key(inventory.Network, text(o["prefix"]))
		if !ok {
			continue
		}
		s.prefixes[key] = true
		s.rows = append(s.rows, map[string]string{"prefix": text(o["prefix"]), "status": text(o["status"]),
			"tenant": text(o["tenant"])})
	}
	asns, err := c.list(ctx, pathASNs, nil)
	if err != nil {
		return nil, err
	}
	for _, o := range asns {
		key, ok := inventory.Key(inventory.ASN, text(o["asn"]))
		if !ok {
			continue
		}
		s.asns[key] = true
		s.rows = append(s.rows, map[string]string{"asn": text(o["asn"]), "tenant": text(o["tenant"])})
	}
	return s, nil
}

// Inventory gives what was read as an inventory to reconcile: an address
// with its DNS name, status and tenant, a network, an autonomous system.
// A row's number is the object's place in what was read.
func (s *Snapshot) Inventory() (inventory.File, error) {
	// an instance that holds nothing of these kinds is an empty inventory
	if len(s.rows) == 0 {
		return inventory.File{}, nil
	}
	data, err := json.Marshal(s.rows)
	if err != nil {
		return inventory.File{}, err
	}
	// the fields are named as NetBox names them, which the reader knows
	return inventory.Read(bytes.NewReader(data), inventory.FormatJSON, nil)
}

// NewAddress is an address to create, with the length of its network and
// the name that points at it.
type NewAddress struct {
	Address string
	DNSName string
}

// Fill is an address record NetBox holds with no DNS name, and the name
// Amass sees point at it.
type Fill struct {
	ID      int
	Address string
	DNSName string
}

// Plan is what would be put into NetBox.
type Plan struct {
	Addresses []NewAddress
	Prefixes  []string
	ASNs      []string
	// Fills are the DNS names to set on records NetBox already holds;
	// only a plan made against what NetBox holds has any.
	Fills []Fill
	// Unplaced counts the names that point at no address of the
	// subject's: NetBox keeps a name only as an address's DNS name.
	Unplaced int
}

// Wanted is everything Amass holds for a subject that NetBox has a place
// for: its own addresses, each with the first name that points at it and
// the length of the smallest of the subject's networks that holds it, its
// networks and its autonomous systems. An address a name points at that
// the subject does not hold (a provider's) is left out.
func Wanted(held inventory.Held) Plan {
	var p Plan
	names := map[string]string{}
	own := map[string]bool{}
	for _, it := range held.Items {
		if it.Kind == inventory.Address && !it.Derived {
			own[it.Key] = true
		}
	}
	for _, it := range held.Items {
		if it.Kind != inventory.Name {
			continue
		}
		placed := false
		for _, a := range it.Addresses {
			if !own[a] {
				continue
			}
			placed = true
			if have, ok := names[a]; !ok || it.Key < have {
				names[a] = it.Key
			}
		}
		if !placed {
			p.Unplaced++
		}
	}
	for _, it := range held.Items {
		if it.Derived {
			continue
		}
		switch it.Kind {
		case inventory.Address:
			addr, err := netip.ParseAddr(it.Key)
			if err != nil {
				continue
			}
			bits := addr.BitLen()
			for _, n := range held.Networks {
				if n.Contains(addr) && (bits == addr.BitLen() || n.Bits() > bits) {
					bits = n.Bits()
				}
			}
			p.Addresses = append(p.Addresses, NewAddress{Address: netip.PrefixFrom(addr, bits).String(),
				DNSName: names[it.Key]})
		case inventory.Network:
			p.Prefixes = append(p.Prefixes, it.Key)
		case inventory.ASN:
			p.ASNs = append(p.ASNs, it.Key)
		}
	}
	sort.Slice(p.Addresses, func(i, j int) bool { return p.Addresses[i].Address < p.Addresses[j].Address })
	sort.Strings(p.Prefixes)
	sort.Strings(p.ASNs)
	return p
}

// Missing is the part of a plan NetBox does not hold yet, and the DNS
// names to set on addresses it holds without one. A record with a DNS
// name is never changed, and only records in the global table are filled:
// the same address in a routing table of its own is another host.
func (p Plan) Missing(s *Snapshot) Plan {
	out := Plan{Unplaced: p.Unplaced}
	for _, a := range p.Addresses {
		key, _ := inventory.Key(inventory.Address, a.Address)
		records, held := s.addresses[key]
		if !held {
			out.Addresses = append(out.Addresses, a)
			continue
		}
		for _, r := range records {
			if r.global && r.dnsName == "" && a.DNSName != "" {
				out.Fills = append(out.Fills, Fill{ID: r.id, Address: a.Address, DNSName: a.DNSName})
			}
		}
	}
	for _, prefix := range p.Prefixes {
		if !s.prefixes[prefix] {
			out.Prefixes = append(out.Prefixes, prefix)
		}
	}
	for _, asn := range p.ASNs {
		if !s.asns[asn] {
			out.ASNs = append(out.ASNs, asn)
		}
	}
	return out
}
