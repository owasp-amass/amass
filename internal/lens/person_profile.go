// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// personProfile holds the name and strong links a person is compared on.
type personProfile struct {
	asset graph.Asset
	id    string
	full  string
	// names are the person's names: the record's, then the others it is
	// known by (graph.PersonAlias)
	names  []personName
	orgs   map[string]bool
	idents map[string]bool
	// contacts are the contact records that name the person and the email
	// identifiers and phones those records give
	contacts map[string]bool
}

// personFamilyKeys are the family names a person is known by: the
// record's, then each other name's, once each.
func personFamilyKeys(p graph.Asset, aliases []string) []string {
	var keys []string
	add := func(fam string) {
		if fam != "" && !slices.Contains(keys, fam) {
			keys = append(keys, fam)
		}
	}
	add(PersonNameKey(graph.ContentString(p, "family_name")))
	for _, a := range aliases {
		add(PersonNameKey(PersonAliasFamily(a)))
	}
	return keys
}

// newPersonProfile reads a person's name, the other names it is known by
// and its strong links.
func newPersonProfile(ctx context.Context, g graph.Graph, p graph.Asset) *personProfile {
	return newPersonProfileWith(ctx, g, p, personAliases(ctx, g, p))
}

// newPersonProfileWith reads a person's strong links, with the other names
// it is known by already read.
func newPersonProfileWith(ctx context.Context, g graph.Graph, p graph.Asset, aliases []string) *personProfile {
	prof := &personProfile{
		asset: p,
		id:    p.ID,
		full:  graph.ContentString(p, "full_name"),
		names: []personName{{
			family: semantics.PlainText(graph.ContentString(p, "family_name")),
			first:  semantics.PlainText(graph.ContentString(p, "first_name")),
			middle: semantics.PlainText(graph.ContentString(p, "middle_name")),
		}},
		orgs:     map[string]bool{},
		idents:   map[string]bool{},
		contacts: map[string]bool{},
	}
	for _, alias := range aliases {
		prof.names = append(prof.names, aliasName(alias))
	}

	// Organizations the person is a member of: Organization --member--> Person.
	if edges, err := g.Edges(ctx, p.ID, "in", "member", time.Time{}); err == nil {
		for _, e := range edges {
			prof.orgs[e.FromID] = true
		}
	}
	// Identifiers the person holds: Person --id--> Identifier.
	if edges, err := g.Edges(ctx, p.ID, "out", "id", time.Time{}); err == nil {
		for _, e := range edges {
			prof.idents[e.ToID] = true
		}
	}
	// Contact records that name the person (ContactRecord --person-->
	// Person), and their contact details: ContactRecord --id--> Identifier
	// and ContactRecord --phone--> Phone.
	for _, cr := range personContactRecords(ctx, g, p.ID) {
		prof.contacts[cr] = true
		for _, d := range contactDetails(ctx, g, cr) {
			prof.contacts[d] = true
		}
	}

	return prof
}

// personContactRecords returns the contact records that name the person.
func personContactRecords(ctx context.Context, g graph.Graph, personID string) []string {
	var out []string
	if edges, err := g.Edges(ctx, personID, "in", "person", time.Time{}); err == nil {
		for _, e := range edges {
			out = append(out, e.FromID)
		}
	}
	return out
}

// contactDetails returns the identifiers (email addresses) and phones a
// contact record gives.
func contactDetails(ctx context.Context, g graph.Graph, cr string) []string {
	var out []string
	for _, label := range []string{"id", "phone"} {
		if edges, err := g.Edges(ctx, cr, "out", label, time.Time{}); err == nil {
			for _, e := range edges {
				out = append(out, e.ToID)
			}
		}
	}
	return out
}
