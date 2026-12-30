// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"strings"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// familySmallBlocks bounds the small networks classified for one
// organization whose names are spread over them.
const familySmallBlocks = 10

// blocksToClassify returns the networks serving enough of the domain's
// names, and, for a directly tied organization none of whose networks does
// (a company whose names are spread over small networks), up to
// familySmallBlocks of its networks, so the other domains they serve are
// found too.
func (s *familySearch) blocksToClassify(direct map[string][]string) []string {
	blocks := s.servingBlocks()
	serving := map[string]bool{}
	for _, b := range blocks {
		for _, h := range s.holders[b] {
			serving[h] = true
		}
	}

	added := map[string]int{}
	for _, b := range s.blocksByNames() {
		if s.netNames[b] >= s.rules.MinHostedNames {
			continue
		}
		for _, h := range s.holders[b] {
			if len(direct[h]) > 0 && !serving[h] && added[h] < familySmallBlocks {
				added[h]++
				blocks = append(blocks, b)
				break
			}
		}
	}

	return blocks
}

// domainLabel is the label of a domain's registered name before its public
// suffix: uticaproductsus for www.uticaproductsus.com.
func domainLabel(domain string) string {
	label, _, _ := strings.Cut(graph.RegisteredDomain(domain), ".")
	return label
}

// namedLike reports whether one of an organization's names is the domain
// label's (semantics.OrgNameMatchesLabel).
func (s *familySearch) namedLike(p *familyProfile, label string) bool {
	for b := range p.brands {
		if semantics.OrgNameMatchesLabel(strings.Fields(b), label) {
			return true
		}
	}
	for _, n := range p.names {
		if semantics.OrgNameMatchesLabel(graph.AddressWords(n), label) {
			return true
		}
	}

	return false
}

// classifyNetworks decides which networks serving enough of the domain's
// names are dedicated to it: those held by an organization directly tied
// to the domain, and those mostly serving its names among the names
// stored for them. It returns the dedicated netblocks and each sampled
// network's registered domains.
func (s *familySearch) classifyNetworks(domain string, direct map[string][]string) (map[string]bool,
	map[string]map[string]int, error) {
	dedicated := map[string]bool{}
	sampled := map[string]map[string]int{}
	kin, domains := s.kin(domain, direct)
	for _, b := range s.blocksToClassify(direct) {
		d, total, err := s.sampleNetwork(b)
		if err != nil {
			return dedicated, sampled, err
		}

		sampled[b] = d

		share, familyShare := 0.0, 0.0
		if total > 0 {
			share = float64(d[domain]) / float64(total)
			n := 0
			for dom := range domains {
				n += d[dom]
			}

			familyShare = float64(n) / float64(total)
		}

		held := false
		holderDomains := map[string]bool{}
		for _, h := range s.holders[b] {
			if len(direct[h]) > 0 || kin[h] {
				held = true
			}
			if p := s.profiles[h]; p != nil {
				for dom := range p.registers {
					holderDomains[graph.RegisteredDomain(dom)] = true
				}
			}
		}

		// A network whose holder has no tie of its own to the domain is not
		// the domain's when an unrelated registered domain has at least as
		// many of its stored names: a hosting provider's network serving
		// several customers is not any one customer's, however few names
		// were stored for it.
		rival := false
		for dom, n := range d {
			if !domains[dom] && !holderDomains[dom] && n >= d[domain] {
				rival = true
			}
		}

		byShare := (share >= s.rules.DedicatedShare || familyShare >= s.rules.DedicatedShare) && !rival

		net := FamilyNetwork{CIDR: s.cidrs[b], Names: s.netNames[b], Share: share, Dedicated: held || byShare}
		if hs := s.holders[b]; len(hs) > 0 {
			if p, ok := s.profiles[hs[0]]; ok {
				net.Holder, net.HolderID = graph.AssetLabel(p.asset), p.asset.ID
			}
		}

		s.report.Networks = append(s.report.Networks, net)
		if net.Dedicated {
			dedicated[b] = true
		}
	}

	return dedicated, sampled, nil
}

// memberNetworks marks the networks held by the institution itself (a
// same-institution member or a department) as the family's, however few of
// the names stored for them are the domain's: a company's network serving
// owaspfdn.org and its other domains is not a provider's.
func (s *familySearch) memberNetworks(domain string, dedicated map[string]bool) {
	own := s.ownMembers()
	for i, n := range s.report.Networks {
		if n.Dedicated {
			continue
		}
		for b, cidr := range s.cidrs {
			if cidr != n.CIDR || s.netNames[b] != n.Names {
				continue
			}
			for _, h := range s.holders[b] {
				m, ok := own[h]
				if !ok {
					continue
				}

				s.report.Networks[i].Dedicated = true
				dedicated[b] = true
				s.holdsNetwork(m, cidr, n.Names, domain)
				break
			}
		}
	}
}
