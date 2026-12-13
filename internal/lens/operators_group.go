// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"sort"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// registryContactLabels are the contacts a registry record names besides
// its registrant.
var registryContactLabels = []string{"abuse_contact", "admin_contact", "technical_contact"}

// RegistrantGroup is the group of organizations an operator's networks are
// registered to, when the registry records of networks registered to
// different organizations name the same contacts: a company that registers
// its networks under several of its own registry organizations, none of
// which holds most of them. It is shown only; nothing is recorded, since
// the records do not say which organization is the parent.
type RegistrantGroup struct {
	Operator graph.Asset `json:"operator"`
	// Registrants are the group's organizations, most networks first.
	Registrants []RegistrantShare `json:"registrants"`
	// Contacts are the contact records the records of at least two of the
	// group's organizations name.
	Contacts []graph.Asset `json:"contacts"`
	// Read is how many of the operator's networks with a registrant were
	// read.
	Read int `json:"read"`
}

// RegistrantShare is one organization of a registrant group and how many of
// the operator's networks are registered to it.
type RegistrantShare struct {
	Organization graph.Asset `json:"organization"`
	Networks     int         `json:"networks"`
}

// RegistrantGroupOf reads the networks an organization operates and returns
// the largest group of at least two of their registrants that the
// registry's records tie together by shared contacts, or nil. It only
// reads.
func RegistrantGroupOf(ctx context.Context, g graph.Graph, op graph.Asset) *RegistrantGroup {
	if op.Type != "Organization" {
		return nil
	}
	members, contacts, read := groupRegistrants(operatorBlocks(ctx, g, op))
	if len(members) < 2 {
		return nil
	}

	out := &RegistrantGroup{Operator: op, Read: read}
	for id, n := range members {
		if a, err := g.GetAsset(ctx, id); err == nil {
			out.Registrants = append(out.Registrants, RegistrantShare{Organization: a, Networks: n})
		}
	}
	if len(out.Registrants) < 2 {
		return nil
	}
	sort.Slice(out.Registrants, func(i, j int) bool {
		a, b := out.Registrants[i], out.Registrants[j]
		if a.Networks != b.Networks {
			return a.Networks > b.Networks
		}
		return a.Organization.ID < b.Organization.ID
	})
	for _, id := range contacts {
		if a, err := g.GetAsset(ctx, id); err == nil {
			out.Contacts = append(out.Contacts, a)
		}
	}
	return out
}

// groupRegistrants joins the registrants of an operator's networks whose
// records name a contact in common and returns the largest such group of
// two or more (by networks, then size): each member with how many networks
// are registered to it, and the contacts at least two members share, in
// order. read is how many networks have a registrant.
func groupRegistrants(blocks []operatorBlock) (map[string]int, []string, int) {
	networks := map[string]int{}
	contactOrgs := map[string]map[string]bool{}
	read := 0
	for _, b := range blocks {
		owners := b.owners()
		if len(owners) > 0 {
			read++
		}
		for id := range owners {
			networks[id]++
		}
		for _, r := range b.records {
			for _, c := range r.contacts {
				for _, id := range r.registrants {
					if contactOrgs[c] == nil {
						contactOrgs[c] = map[string]bool{}
					}
					contactOrgs[c][id] = true
				}
			}
		}
	}

	// registrants that share a contact are one group
	parent := map[string]string{}
	var find func(string) string
	find = func(x string) string {
		if p, ok := parent[x]; ok && p != x {
			r := find(p)
			parent[x] = r
			return r
		}
		parent[x] = x
		return x
	}
	for _, orgs := range contactOrgs {
		var first string
		for id := range orgs {
			if first == "" {
				first = find(id)
				continue
			}
			if r := find(id); r != first {
				parent[r] = first
			}
		}
	}

	groups := map[string][]string{}
	for id := range networks {
		r := find(id)
		groups[r] = append(groups[r], id)
	}
	var best []string
	total := func(ids []string) int {
		n := 0
		for _, id := range ids {
			n += networks[id]
		}
		return n
	}
	for _, ids := range groups {
		if len(ids) < 2 {
			continue
		}
		sort.Strings(ids)
		if best == nil || total(ids) > total(best) || (total(ids) == total(best) &&
			(len(ids) > len(best) || (len(ids) == len(best) && ids[0] < best[0]))) {
			best = ids
		}
	}
	if best == nil {
		return nil, nil, read
	}

	members := map[string]int{}
	for _, id := range best {
		members[id] = networks[id]
	}
	var shared []string
	for c, orgs := range contactOrgs {
		n := 0
		for id := range orgs {
			if _, ok := members[id]; ok {
				n++
			}
		}
		if n >= 2 {
			shared = append(shared, c)
		}
	}
	sort.Strings(shared)
	return members, shared, read
}
