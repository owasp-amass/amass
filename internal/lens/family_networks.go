// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"slices"
	"sort"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// countNameNetblocks adds one to counts for each netblock the name's
// addresses are in, and records the name under each block's holders. (Not to
// be confused with the package-level resolveName, which follows a name's DNS
// alias chain.)
func (s *familySearch) countNameNetblocks(id string, counts map[string]int) error {
	at, recs, err := s.addressRecords(id)
	if err != nil {
		return err
	}

	// the first address record and containing edge reaching each block
	blocks := map[string]netTie{}
	for _, r := range recs {
		nets, err := s.dup.edges(r.ToID, "in", "contains")
		if err != nil {
			return err
		}
		for _, n := range nets {
			if _, ok := blocks[n.FromID]; !ok {
				blocks[n.FromID] = netTie{record: r, contained: n}
			}
		}
	}
	for b, tie := range blocks {
		if _, done := s.cidrs[b]; !done {
			// the assets on the way, read once per block, for its holders'
			// evidence
			name, err := s.dup.asset(at)
			if err != nil {
				return err
			}
			addr, err := s.dup.asset(tie.record.ToID)
			if err != nil {
				return err
			}
			tie.name, tie.addr = name, addr
		}
		if err := s.holdersOf(b, tie); err != nil {
			return err
		}

		counts[b]++
		for _, h := range s.holders[b] {
			if s.heldNames[h] == nil {
				s.heldNames[h] = map[string]bool{}
			}

			s.heldNames[h][id] = true
		}
	}

	return nil
}

// familyAliases is how many aliases in a row a name is followed through.
const familyAliases = 5

// addressRecords returns the address records of a name, and the ID of the
// name that holds them: the name itself, or the one its aliases lead to
// within the same registered domain. An alias to another domain is not
// followed: whose network that is says nothing of this domain.
func (s *familySearch) addressRecords(id string) (string, []graph.Relation, error) {
	domain := ""
	for hop := 0; ; hop++ {
		recs, err := s.dup.edges(id, "out", "dns_record")
		if err != nil {
			return id, nil, err
		}
		alias := ""
		var addrs []graph.Relation
		for _, r := range recs {
			switch relationRRType(r) {
			case 1, 28:
				addrs = append(addrs, r)
			case 5:
				alias = r.ToID
			}
		}
		if len(addrs) > 0 || alias == "" || hop == familyAliases {
			return id, addrs, nil
		}

		if domain == "" {
			name, err := s.dup.asset(id)
			if err != nil {
				return id, nil, err
			}
			domain = graph.RegisteredDomain(graph.FQDNName(name))
		}
		target, err := s.dup.asset(alias)
		if err != nil {
			return id, nil, err
		}
		if target.Type != "FQDN" || graph.RegisteredDomain(graph.FQDNName(target)) != domain {
			return id, nil, nil
		}
		id = alias
	}
}

// addHolders records the organizations a network or AS registration
// record names as controlling it as holders of the block; lead is the way
// from the domain to the record, for their evidence.
func (s *familySearch) addHolders(block, recID string, lead ...leadStep) error {
	orgs, err := s.recordOrganizations(recID, true, lead...)
	if err != nil {
		return err
	}
	for _, id := range orgs {
		if err := s.profileOrganization(id); err != nil {
			return err
		}
		if _, ok := s.profiles[id]; ok && !slices.Contains(s.holders[block], id) {
			s.holders[block] = append(s.holders[block], id)
		}
	}

	return nil
}

// holdersOf records who holds a netblock: the cloud or CDN provider whose
// range feed publishes it, the registrants of its network records, or of
// the AS numbers announcing it. tie is how a name reached the block, for
// the holders' evidence.
func (s *familySearch) holdersOf(block string, tie netTie) error {
	if _, ok := s.cidrs[block]; ok {
		return nil
	}

	a, err := s.dup.asset(block)
	if err != nil {
		return err
	}

	s.cidrs[block] = graph.ContentString(a, "cidr")

	// A netblock a cloud or CDN provider publishes in its range feed names
	// the provider (Netblock --provider--> Organization, the cloud-ranges
	// collector), whether or not a registration for it is stored.
	provs, err := s.dup.edges(block, "out", "provider")
	if err != nil {
		return err
	}
	lead := tie.lead(a)
	for _, p := range provs {
		if err := s.profileOrganization(p.ToID); err != nil {
			return err
		}
		if _, ok := s.profiles[p.ToID]; ok && !slices.Contains(s.holders[block], p.ToID) {
			s.holders[block] = append(s.holders[block], p.ToID)
			if org, err := s.dup.asset(p.ToID); err == nil && len(lead) > 0 {
				s.witnessChain(p.ToID, append(leadEdges(org, lead), WitnessOf(p, a, org)))
			}
		}
	}

	regs, err := s.dup.edges(block, "out", "registration")
	if err != nil {
		return err
	}
	for _, r := range regs {
		if err := s.addHolders(block, r.ToID, toRecord(withStep(lead, leadStep{from: a}), r)...); err != nil {
			return err
		}
	}
	if len(s.holders[block]) > 0 {
		return nil
	}

	ases, err := s.dup.edges(block, "in", "announces")
	if err != nil {
		return err
	}
	for _, as := range ases {
		recs, err := s.dup.edges(as.FromID, "out", "registration")
		if err != nil {
			return err
		}
		var asLead []leadStep
		if len(lead) > 0 && len(recs) > 0 {
			if num, err := s.dup.asset(as.FromID); err == nil {
				asLead = withStep(lead, leadStep{from: num, to: a, edge: as})
				asLead = withStep(asLead, leadStep{from: num})
			}
		}
		for _, r := range recs {
			if err := s.addHolders(block, r.ToID, toRecord(asLead, r)...); err != nil {
				return err
			}
		}
	}

	return nil
}

// directTies are the organizations tied to the domain by something other
// than a network: registering it, certificates for its names, or a
// registration contact role with an address in it.
func (s *familySearch) directTies(domain string) map[string][]string {
	ties := map[string][]string{}
	for id, p := range s.profiles {
		if p.registers[domain] {
			ties[id] = append(ties[id], "registered "+domain)
		}
		if n := p.certified[domain]; n > 0 {
			ties[id] = append(ties[id], fmt.Sprintf("named on %d certificate(s) for %s names", n, domain))
		}
		if p.contactFor[domain] && p.emails[domain] {
			ties[id] = append(ties[id], fmt.Sprintf("registration contact for %s with a %s address", domain, domain))
		}
		if u := s.websites[id]; u != "" {
			ties[id] = append(ties[id], fmt.Sprintf("publishes %s as its official website", u))
		}
	}

	// An organization named like the domain (OWASP for owasp.org,
	// Utica Products for uticaproducts.com) is tied when it is tied some other way, or when it
	// holds a network serving the domain's names: a company whose networks
	// serve several of its brands has no network mostly serving any one.
	label := domainLabel(domain)
	for id, p := range s.profiles {
		if !s.namedLike(p, label) {
			continue
		}
		if len(ties[id]) > 0 {
			ties[id] = append(ties[id], fmt.Sprintf("named like %s", domain))
			continue
		}
		// Its networks count together: a company's names spread over many
		// small networks (a company's many /24s) have no one network serving
		// enough of them.
		if n := len(s.heldNames[id]); n >= s.rules.MinHostedNames {
			ties[id] = append(ties[id], fmt.Sprintf("named like %s, and %d of the sampled names resolve into its "+
				"networks", domain, n))
		}
	}

	return ties
}

// servingBlocks lists the networks serving enough of the domain's sampled
// names to be classified, most names first.
func (s *familySearch) servingBlocks() []string {
	blocks := s.blocksByNames()
	return slices.DeleteFunc(blocks, func(b string) bool { return s.netNames[b] < s.rules.MinHostedNames })
}

// blocksByNames lists the networks the sampled names resolve into, those
// with the most names first.
func (s *familySearch) blocksByNames() []string {
	blocks := make([]string, 0, len(s.netNames))
	for b := range s.netNames {
		blocks = append(blocks, b)
	}

	sort.Slice(blocks, func(i, j int) bool {
		if s.netNames[blocks[i]] != s.netNames[blocks[j]] {
			return s.netNames[blocks[i]] > s.netNames[blocks[j]]
		}

		return blocks[i] < blocks[j]
	})

	return blocks
}

// ownMembers are the members that are the institution itself (a
// same-institution member or a department), by organization ID, with their
// place in the report.
func (s *familySearch) ownMembers() map[string]int {
	own := map[string]int{}
	for i, m := range s.report.Members {
		if m.Relation == FamilySame || m.Relation == FamilyDepartment {
			own[m.Organization.ID] = i
		}
	}
	return own
}

// holdsNetwork adds to a member's evidence that it holds a network serving
// some of the domain's names.
func (s *familySearch) holdsNetwork(member int, cidr string, names int, domain string) {
	m := &s.report.Members[member]
	m.Evidence = append(m.Evidence, fmt.Sprintf("holds %s, which serves %d of the sampled %s names", cidr, names,
		domain))
}

// smallNetworks lists the networks the institution itself holds that serve
// too few of the domain's sampled names to be classified, at most
// familySmallBlocks of them, most names first: a second network of its own
// is its own, however few names it serves.
func (s *familySearch) smallNetworks(domain string, dedicated map[string]bool,
	sampled map[string]map[string]int) error {
	listed := map[string]bool{}
	for _, n := range s.report.Networks {
		listed[n.CIDR] = true
	}
	own := s.ownMembers()
	added := 0
	for _, b := range s.blocksByNames() {
		if listed[s.cidrs[b]] || added >= familySmallBlocks {
			continue
		}
		holder := slices.IndexFunc(s.holders[b], func(h string) bool { _, ok := own[h]; return ok })
		if holder < 0 {
			continue
		}

		d, total, err := s.sampleNetwork(b)
		if err != nil {
			return err
		}
		sampled[b], dedicated[b] = d, true
		share := 0.0
		if total > 0 {
			share = float64(d[domain]) / float64(total)
		}
		id := s.holders[b][holder]
		s.report.Networks = append(s.report.Networks, FamilyNetwork{CIDR: s.cidrs[b], Names: s.netNames[b],
			Share: share, Dedicated: true, Holder: graph.AssetLabel(s.profiles[id].asset), HolderID: id})
		s.holdsNetwork(own[id], s.cidrs[b], s.netNames[b], domain)
		added++
	}
	return nil
}

// providerNetworks marks the networks whose holders turned out to be
// providers rather than family: they are not the family's networks, however
// many of their stored names are the domain's.
func (s *familySearch) providerNetworks() {
	other := map[string]bool{}
	for _, m := range s.report.Members {
		if m.Relation == FamilyOther {
			other[m.Organization.ID] = true
		}
	}
	for i, n := range s.report.Networks {
		if n.Dedicated && other[n.HolderID] {
			s.report.Networks[i].Dedicated = false
		}
	}
}

// sampleNetwork counts the registered domains of the names whose addresses
// are in the netblock.
func (s *familySearch) sampleNetwork(block string) (map[string]int, int, error) {
	out := map[string]int{}
	total := 0

	ips, err := s.dup.firstEdges(block, "out", "contains", s.rules.SampleNetwork)
	if err != nil {
		return out, 0, err
	}

	for i, ip := range ips {
		if i >= s.rules.SampleNetwork {
			break
		}

		names, err := s.dup.edges(ip.ToID, "in", "dns_record")
		if err != nil {
			return out, total, err
		}
		for _, n := range names {
			a, err := s.dup.asset(n.FromID)
			if err != nil {
				return out, total, err
			}
			if name := graph.ContentString(a, "name"); name != "" && !reverseLookupName(a) {
				out[graph.RegisteredDomain(name)]++
				total++
			}
		}
	}

	return out, total, nil
}
