// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/registrant"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// A tag (an analytics or tag-manager ID, an ad seller account) that the
// sites of two unrelated organizations carry is a vendor's, a conference's
// or a platform's, put on every member's site: it says who runs the sites'
// tooling, not who owns them, so it ties none of them. The organizations
// are told apart by their names; two names that share a distinctive word
// (one not in the generic words of org_names.json) are taken for one
// institution's, so the two records of a renamed or doubly recorded
// institution (a college and the university it became) do not count as
// two.

// DomainOwners returns the names of the organizations a registered domain
// was admitted into the scope of (review.Journal.DomainOwners).
type DomainOwners func(domain string) []string

type domainOwnersKey struct{}

// WithDomainOwners returns ctx carrying where the related-domains search
// reads which organizations the scope expansion admitted a domain for, so a
// tag carried by another organization's admitted domain is known as shared.
func WithDomainOwners(ctx context.Context, f DomainOwners) context.Context {
	if f == nil {
		return ctx
	}
	return context.WithValue(ctx, domainOwnersKey{}, f)
}

// sharedTag reports whether the sites carrying a tag (apexes) belong to two
// or more unrelated organizations: their registrants, and the organizations
// they were admitted for. Sites whose owner is not known count for no one.
func sharedTag(ctx context.Context, g graph.Graph, apexes map[string]bool) bool {
	owners, _ := ctx.Value(domainOwnersKey{}).(DomainOwners)
	var names []string
	for apex := range apexes {
		if owners != nil {
			names = append(names, owners(apex)...)
		}
		names = append(names, registrantOrgNames(ctx, g, apex)...)
	}
	return institutions(names) >= 2
}

// registrantOrgNames returns the names of the organizations a registered
// domain's stored registration names as its registrant, privacy services
// and placeholders left out.
func registrantOrgNames(ctx context.Context, g graph.Graph, apex string) []string {
	resolver, ok := g.(graph.AssetResolver)
	if !ok {
		return nil
	}
	res, err := resolver.ResolveAsset(ctx, graph.AssetSelector{Type: "FQDN", Field: "name", Value: apex}, 2)
	if err != nil || len(res.Candidates) == 0 {
		return nil
	}

	var names []string
	regs, _ := g.Edges(ctx, res.Candidates[0].Asset.ID, "out", "registration", time.Time{})
	for _, r := range regs {
		contacts, _ := g.Edges(ctx, r.ToID, "out", "registrant_contact", time.Time{})
		for _, c := range contacts {
			orgs, _ := g.Edges(ctx, c.ToID, "out", "organization", time.Time{})
			for _, o := range orgs {
				org, err := g.GetAsset(ctx, o.ToID)
				if err != nil || org.Type != "Organization" {
					continue
				}
				name := graph.ContentString(org, "name")
				if name == "" || registrant.IsPrivacyProxyName(name) || semantics.IsPlaceholderOrganization(name) {
					continue
				}
				names = append(names, name)
			}
		}
	}
	return names
}

// institutions counts the institutions among organization names: names
// that share a distinctive word are one institution's. A name with no
// distinctive word names no one in particular and is not counted.
func institutions(names []string) int {
	var groups []map[string]bool
	for _, n := range names {
		words := distinctiveWords(n)
		if len(words) == 0 {
			continue
		}
		var joined map[string]bool
		kept := groups[:0]
		for _, g := range groups {
			if sharesAny(g, words) {
				if joined == nil {
					joined = g
				} else {
					for w := range g {
						joined[w] = true
					}
					continue
				}
			}
			kept = append(kept, g)
		}
		groups = kept
		if joined == nil {
			joined = map[string]bool{}
			groups = append(groups, joined)
		}
		for w := range words {
			joined[w] = true
		}
	}
	return len(groups)
}

// distinctiveWords are the words of an organization's name, as names are
// compared, that are not generic.
func distinctiveWords(name string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(semantics.OrgNameKey(name)) {
		w = strings.Trim(w, "-")
		if len(w) >= 3 && !semantics.IsOrgGenericWord(w) {
			out[w] = true
		}
	}
	return out
}

func sharesAny(a, b map[string]bool) bool {
	for w := range b {
		if a[w] {
			return true
		}
	}
	return false
}
