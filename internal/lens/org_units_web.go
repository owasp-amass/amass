// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// A department is often stored with a website that is a page of its
// organization's site, or a host under its domain: a map's places and an
// institution's own directory give the library, the arts center and the
// campus shop each its page. With the same address, or a name that carries
// the organization's, that is a question a person can answer at a glance.
// The page alone is not: a site also gives pages to its partners.

// WebsiteUnit is an organization whose website is a page of another's site.
type WebsiteUnit struct {
	Parent graph.Asset
	Unit   graph.Asset
	// Fit is how the unit seems to relate to the parent: FitPart, or
	// FitAffiliate for one named like a separate body (a foundation).
	Fit Fit
	// URL is the unit's website, and Signals why the two belong together, the
	// same for every unit found the same way.
	URL     string
	Signals []string
	Witness []graph.WitnessEdge
}

// Candidate is the unit as the relation it would record, for a listing
// beside the units found otherwise.
func (u WebsiteUnit) Candidate() RelationCandidate {
	label, _ := u.Fit.Relation()
	return RelationCandidate{FromID: u.Parent.ID, From: graph.AssetLabel(u.Parent), Label: label, ToID: u.Unit.ID,
		To: graph.AssetLabel(u.Unit), Confidence: orgUnitConfidence, Witness: u.Witness,
		Signals: append([]string{"website: " + u.URL}, u.Signals...)}
}

// FindWebsiteUnits returns the organizations among orgIDs whose website is a
// page, or a host, under the domain another stored organization has its
// official website on, and which are at the same address or named after it.
// Pairs already related, and two records of one name, are left out. It
// reads only.
func FindWebsiteUnits(ctx context.Context, g graph.Graph, orgIDs []string) ([]WebsiteUnit, error) {
	s := &dupSearch{ctx: ctx, graph: g, profiles: map[string]*orgProfile{}}
	parents := map[string]*orgProfile{}
	var out []WebsiteUnit
	for _, id := range orgIDs {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		sites, err := s.edges(id, "out", "website")
		if err != nil {
			return out, err
		}
		for _, e := range sites {
			u, err := s.asset(e.ToID)
			if err != nil {
				continue
			}
			key := websiteKey(u)
			domain := graph.RegisteredDomain(strings.SplitN(key, "/", 2)[0])
			if key == "" || domain == "" {
				continue
			}
			if key == domain {
				// it has the domain's site itself: one record of the
				// organization, or a question the duplicate search asks
				break
			}
			parent, read := parents[domain]
			if !read {
				parent = s.siteOrganization(domain)
				parents[domain] = parent
			}
			if parent == nil || parent.asset.ID == id {
				continue
			}
			unit, ok := s.profileID(id)
			if !ok {
				break
			}
			if w, ok := websiteUnit(parent, unit, domain); ok {
				w.URL = urlString(u)
				w.Witness = []graph.WitnessEdge{WitnessOf(e, unit.asset, u)}
				out = append(out, w)
				break
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Parent.ID < out[j].Parent.ID })
	return out, nil
}

// siteOrganization is the organization whose official website is the
// domain's, the one chooseSurvivor ranks first when several give it.
func (s *dupSearch) siteOrganization(domain string) *orgProfile {
	r, ok := s.graph.(graph.AssetResolver)
	if !ok {
		return nil
	}
	res, err := r.ResolveAsset(s.ctx, graph.AssetSelector{Type: "FQDN", Field: "name", Value: domain}, 2)
	if err != nil || len(res.Candidates) != 1 {
		return nil
	}
	var best *orgProfile
	for i, t := range WebsiteOrganizations(s.ctx, s.graph, res.Candidates[0].Asset) {
		if i == GapMaxShared {
			break
		}
		p, ok := s.profileID(t.Org.ID)
		if !ok {
			continue
		}
		if best != nil {
			p, _ = chooseSurvivor(best, p)
		}
		best = p
	}
	return best
}

// websiteUnit reports whether an organization with its website under the
// parent's domain belongs with the parent, and why.
func websiteUnit(parent, unit *orgProfile, domain string) (WebsiteUnit, bool) {
	if unit.related[parent.asset.ID] || parent.related[unit.asset.ID] || firstShared(parent.brands, unit.brands) != "" {
		return WebsiteUnit{}, false
	}
	why := []string{"its website is part of " + domain}
	if firstShared(parent.locations, unit.locations) != "" || firstShared(parent.addresses, unit.addresses) != "" {
		why = append(why, "at the same address")
	} else if namedAfter(unit, parent) {
		why = append(why, "named after it")
	} else {
		return WebsiteUnit{}, false
	}

	w := WebsiteUnit{Parent: parent.asset, Unit: unit.asset, Signals: why, Fit: FitPart}
	if BestFit(graph.AssetLabel(unit.asset), graph.AssetLabel(parent.asset), nil) == FitAffiliate {
		w.Fit = FitAffiliate
	}
	return w, true
}

// namedAfter reports whether one of an organization's names has the initials
// or every distinctive word of one of another's.
func namedAfter(unit, parent *orgProfile) bool {
	stop := semantics.OrgInitialsStopWords()
	for u := range unit.brands {
		for p := range parent.brands {
			if initials := abbreviation(p, stop); len(initials) >= 3 && hasPhrase(u, []string{initials}) {
				return true
			}
			distinct := distinctiveWords(p)
			missing := false
			for w := range distinct {
				missing = missing || !hasPhrase(u, []string{w})
			}
			if len(distinct) > 0 && !missing {
				return true
			}
		}
	}
	return false
}
