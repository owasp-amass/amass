// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/registrant"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// orgUnitDomainConfidence is written on an accepted org_unit edge whose name
// hierarchy is backed by a domain link only: supporting evidence, below the
// strong links' orgUnitConfidence.
const orgUnitDomainConfidence = 55

// orgUnitDomainLabels are the edges from a host, or from a service on it,
// that name another host: a CNAME or NS target, a redirect, a content source
// the site loads and an origin it lets call it.
var orgUnitDomainLabels = map[string]bool{"redirects_to": true, "content_source": true, "allowed_origin": true}

// orgUnitDomains finds what the organizations' domains say about their
// hierarchy: a host beneath one of the parent's registered domains that names
// a host in one of the unit's (orgUnitDomainLink).
type orgUnitDomains struct {
	ctx     context.Context
	g       graph.Graph
	domains map[string]map[string]string // org ID -> registered domain -> apex ID
}

func newOrgUnitDomains(ctx context.Context, g graph.Graph) *orgUnitDomains {
	return &orgUnitDomains{ctx: ctx, g: g, domains: map[string]map[string]string{}}
}

// of returns an organization's registered domains (those whose registration
// names a contact of the organization) and their apexes.
func (d *orgUnitDomains) of(orgID string) map[string]string {
	if ds, ok := d.domains[orgID]; ok {
		return ds
	}
	ds := map[string]string{}
	d.domains[orgID] = ds
	contacts, err := d.g.Edges(d.ctx, orgID, "in", "organization", time.Time{})
	if err != nil {
		return ds
	}
	for _, ce := range contacts {
		for _, label := range []string{"registrant_contact", "registrant"} {
			recs, err := d.g.Edges(d.ctx, ce.FromID, "in", label, time.Time{})
			if err != nil {
				continue
			}
			for _, re := range recs {
				apexes, err := d.g.Edges(d.ctx, re.FromID, "in", "registration", time.Time{})
				if err != nil {
					continue
				}
				for _, ae := range apexes {
					apex, err := d.g.GetAsset(d.ctx, ae.FromID)
					if err != nil || apex.Type != "FQDN" {
						continue
					}
					if reg := graph.RegisteredDomain(graph.FQDNName(apex)); reg != "" {
						ds[reg] = apex.ID
					}
				}
			}
		}
	}
	return ds
}

// link returns the first host beneath one of the parent's registered domains
// that names a host in one of the unit's, and the edges that witness it.
func (d *orgUnitDomains) link(parentID, unitID string) (string, []graph.WitnessEdge) {
	unit := d.of(unitID)
	if len(unit) == 0 {
		return "", nil
	}
	parent := d.of(parentID)
	regs := make([]string, 0, len(parent))
	for reg := range parent {
		if _, shared := unit[reg]; !shared {
			regs = append(regs, reg)
		}
	}
	sort.Strings(regs)
	for _, reg := range regs {
		for _, hostID := range apexHosts(d.ctx, d.g, parent[reg]) {
			if sig, w := d.hostLink(hostID, unit); sig != "" {
				return sig, w
			}
		}
	}
	return "", nil
}

// orgUnitPageRedirects is how many of a host's pages are checked for a
// redirect into a unit's domain.
const orgUnitPageRedirects = 200

// hostLink returns the host's CNAME or NS target, its services' redirect,
// content source or allowed origin, or its crawled pages' redirect, that is
// a host in one of the unit's registered domains.
func (d *orgUnitDomains) hostLink(hostID string, unit map[string]string) (string, []graph.WitnessEdge) {
	host := hostID
	if a, err := d.g.GetAsset(d.ctx, hostID); err == nil {
		host = graph.FQDNName(a)
	}
	if recs, err := d.g.Edges(d.ctx, hostID, "out", "dns_record", time.Time{}); err == nil {
		for _, re := range recs {
			if name, typ, ok := d.unitHost(re.ToID, unit); ok {
				return "domain link: " + host + " points to " + name, []graph.WitnessEdge{witnessOf(re, "FQDN", typ)}
			}
		}
	}
	ports, err := d.g.Edges(d.ctx, hostID, "out", "port", time.Time{})
	if err != nil {
		return "", nil
	}
	for _, pe := range ports {
		out, err := d.g.Edges(d.ctx, pe.ToID, "out", "", time.Time{})
		if err != nil {
			continue
		}
		for _, oe := range out {
			if !orgUnitDomainLabels[oe.Label] {
				continue
			}
			if name, typ, ok := d.unitHost(oe.ToID, unit); ok {
				return "domain link: a service of " + host + " names " + name + " (" + oe.Label + ")",
					[]graph.WitnessEdge{witnessOf(pe, "FQDN", "Service"), witnessOf(oe, "Service", typ)}
			}
		}
	}
	return d.pageLink(hostID, host, unit)
}

// pageLink returns a crawled page of the host that redirects to a host in
// one of the unit's registered domains (URL --redirects_to--> URL).
func (d *orgUnitDomains) pageLink(hostID, host string, unit map[string]string) (string, []graph.WitnessEdge) {
	pages, err := d.g.Edges(d.ctx, hostID, "in", "domain", time.Time{})
	if err != nil {
		return "", nil
	}
	for i, pe := range pages {
		if i >= orgUnitPageRedirects {
			break
		}
		out, err := d.g.Edges(d.ctx, pe.FromID, "out", "redirects_to", time.Time{})
		if err != nil {
			continue
		}
		for _, oe := range out {
			if name, typ, ok := d.unitHost(oe.ToID, unit); ok {
				return "domain link: a page of " + host + " redirects to " + name,
					[]graph.WitnessEdge{witnessOf(pe, "URL", "FQDN"), witnessOf(oe, "URL", typ)}
			}
		}
	}
	return "", nil
}

// unitHost returns the host name and type of an FQDN or URL asset when it is
// in one of the unit's registered domains.
func (d *orgUnitDomains) unitHost(id string, unit map[string]string) (string, string, bool) {
	a, err := d.g.GetAsset(d.ctx, id)
	if err != nil {
		return "", "", false
	}
	var name string
	switch a.Type {
	case "FQDN":
		name = graph.FQDNName(a)
	case "URL":
		name = strings.ToLower(graph.ContentString(a, "host"))
	default:
		return "", "", false
	}
	_, ok := unit[graph.RegisteredDomain(name)]
	return name, a.Type, ok && name != ""
}

// domainLinkedUnits proposes the parent and unit pairs a name hierarchy, or a
// document, shows and a domain link supports, among every stored
// organization: a name match alone never proposes. Pairs already proposed
// (seen) or linked are skipped.
func domainLinkedUnits(ctx context.Context, g graph.Graph, seen map[[2]string]bool, docs orgUnitDocs,
	d *orgUnitDomains) ([]RelationCandidate, error) {
	orgs, err := g.FindAssets(ctx, "Organization", time.Time{}, 0)
	if err != nil {
		return nil, err
	}

	stop := semantics.OrgInitialsStopWords()
	type light struct {
		asset                graph.Asset
		name, brand, acronym string
	}
	var all []light
	byBrand, byAcronym := map[string][]int{}, map[string][]int{}
	for _, o := range orgs {
		name := graph.ContentString(o, "name")
		if name == "" || registrant.IsPrivacyProxyName(name) || semantics.IsPlaceholderOrganization(name) ||
			graph.IsPlaceholder(o) {
			continue
		}
		l := light{asset: o, name: name, brand: semantics.OrgNameKey(name)}
		l.acronym = abbreviation(l.brand, stop)
		byBrand[l.brand] = append(byBrand[l.brand], len(all))
		if len(l.acronym) >= 2 {
			byAcronym[l.acronym] = append(byAcronym[l.acronym], len(all))
		}
		all = append(all, l)
	}

	// the pairs whose names say one is the other's unit: the unit's name
	// begins with the parent's acronym or with its whole name
	pairs := map[[2]int]bool{}
	for u, l := range all {
		words := strings.Fields(l.brand)
		for k := 1; k < len(words); k++ {
			for _, p := range byBrand[strings.Join(words[:k], " ")] {
				pairs[[2]int{p, u}] = true
			}
		}
		if len(words) > 0 {
			for _, p := range byAcronym[words[0]] {
				pairs[[2]int{p, u}] = true
			}
		}
	}
	// and those a document states, by folded names
	byFold := map[string][]int{}
	for i, l := range all {
		byFold[docFold(l.name)] = append(byFold[docFold(l.name)], i)
	}
	for k := range docs {
		for _, u := range byFold[k[0]] {
			for _, p := range byFold[k[1]] {
				pairs[[2]int{p, u}] = true
			}
		}
	}

	profiles := map[int]*orgUnitProfile{}
	profile := func(i int) *orgUnitProfile {
		if p, ok := profiles[i]; ok {
			return p
		}
		p := newOrgUnitProfile(ctx, g, all[i].asset, all[i].name)
		profiles[i] = p
		return p
	}

	var out []RelationCandidate
	for pair := range pairs {
		a, b := profile(pair[0]), profile(pair[1])
		key := [2]string{a.id, b.id}
		if key[0] > key[1] {
			key[0], key[1] = key[1], key[0]
		}
		if a.id == b.id || seen[key] || a.linked[b.id] || b.linked[a.id] {
			continue
		}
		seen[key] = true

		parent, unit, nameSig, ok := orgUnitHierarchy(a, b)
		if !ok {
			parent, unit, nameSig, ok = docs.hierarchy(a, b)
		}
		if !ok {
			continue
		}
		linkSig, witness := d.link(parent.id, unit.id)
		if linkSig == "" {
			continue
		}
		out = append(out, RelationCandidate{FromID: parent.id, From: parent.name, Label: orgUnitKind,
			ToID: unit.id, To: unit.name, Confidence: orgUnitDomainConfidence,
			Signals: []string{nameSig, linkSig}, Witness: witness})
	}
	return out, nil
}
