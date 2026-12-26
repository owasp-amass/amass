// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package org

import (
	"context"
	"strings"
	"time"

	"github.com/caffix/stringset"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdb "github.com/owasp-amass/amass/v5/internal/db"
	"github.com/owasp-amass/amass/v5/internal/graph"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamcon "github.com/owasp-amass/open-asset-model/contact"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

// OrgsSharingName returns the organizations recorded under one of the given
// names (an organization's common or legal name), found through the name
// identifiers the graph de-duplicates on. A shared name is a weak signal on
// its own — companies in different jurisdictions reuse names — so these
// candidates are scored, never merged on the name alone. Read-only.
func OrgsSharingName(sess et.Session, names []string) []*dbt.Entity {
	orgents, err := orgsWithSameNames(sess, names)
	if err != nil {
		return nil
	}

	return orgents
}

// OrgsSharingIdentifier returns the other organizations that hold one of the
// same registered identifiers as orgent (the same LEI, company number, SEC
// CIK, and so on). Identifiers are de-duplicated in the graph by value and
// type, so organizations that share one point at the same Identifier entity;
// this walks orgent's "id" edges to those shared entities and back along their
// incoming "id" edges to the other organizations. A shared identifier is the
// strongest duplicate signal, so these candidates are worth scoring. The walk
// is read-only and bounded by how many identifiers orgent holds; orgent itself
// is never returned. An aircraft's registration is passed over: two companies
// can share an aircraft, or one can have sold it to the other.
func OrgsSharingIdentifier(sess et.Session, orgent *dbt.Entity) []*dbt.Entity {
	return orgsSharing(sess, orgent, "id")
}

// OrgsSharingAccount returns the other organizations linked to one of the
// same platform accounts as orgent (Organization --account--> Account and
// back). An account is linked to an organization only once something ties
// it to the organization, so two holding one may be one company. Read-only;
// orgent is never returned.
func OrgsSharingAccount(sess et.Session, orgent *dbt.Entity) []*dbt.Entity {
	return orgsSharing(sess, orgent, "account")
}

// OrgsSharingWebsite returns the other organizations that give the same
// official website as orgent (Organization --website--> URL), the site
// written with or without a leading www, and over http or https, included.
// One organization stored under a former name and its current one gives one
// site in both records, and so may a parent and its units, so these
// candidates are scored, never merged on the website alone. Read-only;
// orgent is never returned.
func OrgsSharingWebsite(sess et.Session, orgent *dbt.Entity) []*dbt.Entity {
	if orgent == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(sess.Ctx(), 30*time.Second)
	defer cancel()

	edges, err := sess.DB().OutgoingEdges(ctx, orgent, time.Time{}, "website")
	if err != nil {
		return nil
	}
	seen := stringset.New(orgent.ID)
	defer seen.Close()
	asked := stringset.New()
	defer asked.Close()

	var out []*dbt.Entity
	for _, site := range amassdb.EachEdgeEnd(ctx, sess.DB(), edges, false) {
		u, ok := site.Asset.(*oamurl.URL)
		if !ok {
			continue
		}
		for _, raw := range websiteForms(u) {
			if asked.Has(raw) {
				continue
			}
			asked.Insert(raw)
			urls, err := sess.DB().FindEntitiesByContent(ctx, oam.URL, time.Time{}, 1, dbt.ContentFilters{"url": raw})
			if err != nil || len(urls) == 0 {
				continue
			}
			holders, err := sess.DB().IncomingEdges(ctx, urls[0], time.Time{}, "website")
			if err != nil {
				continue
			}
			for _, a := range amassdb.EachEdgeEnd(ctx, sess.DB(), holders, true) {
				if _, ok := a.Asset.(*oamorg.Organization); ok && !seen.Has(a.ID) {
					seen.Insert(a.ID)
					out = append(out, a)
				}
			}
		}
	}
	return out
}

// websiteForms returns the ways one site's address is written: over http and
// https, with and without a leading www.
func websiteForms(u *oamurl.URL) []string {
	host := strings.TrimPrefix(strings.ToLower(u.Host), "www.")
	if host == "" {
		return []string{u.Raw}
	}
	path := u.Path
	if path == "" {
		path = "/"
	}
	forms := []string{u.Raw}
	for _, scheme := range []string{"https", "http"} {
		for _, h := range []string{host, "www." + host} {
			forms = append(forms, scheme+"://"+h+path)
		}
	}
	return forms
}

// orgsSharing walks orgent's label edges to the entities they reach, which
// the graph de-duplicates by value, and back along their incoming label edges
// to the other organizations.
func orgsSharing(sess et.Session, orgent *dbt.Entity, label string) []*dbt.Entity {
	if orgent == nil {
		return nil
	}

	ctx, cancel := context.WithTimeout(sess.Ctx(), 30*time.Second)
	defer cancel()

	seen := stringset.New()
	defer seen.Close()
	seen.Insert(orgent.ID)

	var out []*dbt.Entity
	ids, err := sess.DB().OutgoingEdges(ctx, orgent, time.Time{}, label)
	if err != nil {
		return nil
	}

	for _, ident := range amassdb.EachEdgeEnd(ctx, sess.DB(), ids, false) {
		if id, ok := ident.Asset.(*oamgen.Identifier); ok && id.Type == graph.AircraftIdentifier {
			continue
		}
		// other assets reach the entity by the same label; keep only
		// organizations
		holders, err := sess.DB().IncomingEdges(ctx, ident, time.Time{}, label)
		if err != nil {
			continue
		}

		for _, a := range amassdb.EachEdgeEnd(ctx, sess.DB(), holders, true) {
			if seen.Has(a.ID) {
				continue
			}
			if _, ok := a.Asset.(*oamorg.Organization); ok {
				seen.Insert(a.ID)
				out = append(out, a)
			}
		}
	}

	return out
}

// OrgsSharingPhone returns the other organizations that share a phone number
// with orgent, reached through contact records
// (Organization ← ContactRecord --phone--> Phone and back). A shared phone is
// a weaker signal than a shared identifier — switchboards and answering
// services are reused — so these candidates warrant a proposal for review
// rather than an automatic merge. The walk is read-only; orgent is never
// returned.
func OrgsSharingPhone(sess et.Session, orgent *dbt.Entity) []*dbt.Entity {
	if orgent == nil {
		return nil
	}

	ctx, cancel := context.WithTimeout(sess.Ctx(), 30*time.Second)
	defer cancel()

	seen := stringset.New()
	defer seen.Close()
	seen.Insert(orgent.ID)

	var out []*dbt.Entity
	crs, err := sess.DB().IncomingEdges(ctx, orgent, time.Time{}, "organization")
	if err != nil {
		return nil
	}

	for _, cr := range amassdb.EachEdgeEnd(ctx, sess.DB(), crs, true) {
		if _, ok := cr.Asset.(*oamcon.ContactRecord); !ok {
			continue
		}

		phones, err := sess.DB().OutgoingEdges(ctx, cr, time.Time{}, "phone")
		if err != nil {
			continue
		}

		for _, ph := range amassdb.EachEdgeEnd(ctx, sess.DB(), phones, false) {
			out = append(out, orgsOnPhone(ctx, sess, ph, seen)...)
		}
	}

	return out
}

// orgsOnPhone returns the organizations whose contact records carry the phone
// entity ph, skipping any already in seen. Read-only.
func orgsOnPhone(ctx context.Context, sess et.Session, ph *dbt.Entity, seen *stringset.Set) []*dbt.Entity {
	var out []*dbt.Entity

	crs, err := sess.DB().IncomingEdges(ctx, ph, time.Time{}, "phone")
	if err != nil {
		return nil
	}

	for _, cr := range amassdb.EachEdgeEnd(ctx, sess.DB(), crs, true) {
		if _, ok := cr.Asset.(*oamcon.ContactRecord); !ok {
			continue
		}

		out = append(out, orgsOnContactRecord(ctx, sess, cr, seen)...)
	}

	return out
}

// OrgsSharingAddress returns the other organizations that share a street
// address with orgent, reached through its locations and contact records
// (Organization → legal_address/hq_address/location → StreetAddress and back, and
// via a ContactRecord at the same location). A shared address is a supporting
// signal — shared buildings and registered-agent addresses are reused by many
// companies — so these candidates are scored, never merged on the address
// alone. The walk is read-only; orgent is never returned.
func OrgsSharingAddress(sess et.Session, orgent *dbt.Entity) []*dbt.Entity {
	if orgent == nil {
		return nil
	}

	ctx, cancel := context.WithTimeout(sess.Ctx(), 30*time.Second)
	defer cancel()

	var locs []*dbt.Entity
	if edges, err := sess.DB().OutgoingEdges(ctx, orgent, time.Time{}, "legal_address", "hq_address",
		"street_address"); err == nil {
		for _, a := range amassdb.EachEdgeEnd(ctx, sess.DB(), edges, false) {
			if _, ok := a.Asset.(*oamcon.StreetAddress); ok {
				locs = append(locs, a)
			}
		}
	}

	// expand to the stored locations that match these ones
	locs = append(locs, matchingStreetAddresses(sess, locs)...)

	seen := stringset.New()
	defer seen.Close()
	seen.Insert(orgent.ID)

	var out []*dbt.Entity
	for _, loc := range locs {
		edges, err := sess.DB().IncomingEdges(ctx, loc, time.Time{}, "legal_address", "hq_address", "street_address")
		if err != nil {
			continue
		}

		for _, a := range amassdb.EachEdgeEnd(ctx, sess.DB(), edges, true) {
			switch a.Asset.(type) {
			case *oamorg.Organization:
				if !seen.Has(a.ID) {
					seen.Insert(a.ID)
					out = append(out, a)
				}
			case *oamcon.ContactRecord:
				out = append(out, orgsOnContactRecord(ctx, sess, a, seen)...)
			}
		}
	}

	return out
}

// orgsOnContactRecord returns the organizations a contact record names through
// its "organization" edges, skipping any already in seen. Read-only.
func orgsOnContactRecord(ctx context.Context, sess et.Session, cr *dbt.Entity, seen *stringset.Set) []*dbt.Entity {
	var out []*dbt.Entity

	edges, err := sess.DB().OutgoingEdges(ctx, cr, time.Time{}, "organization")
	if err != nil {
		return nil
	}

	for _, a := range amassdb.EachEdgeEnd(ctx, sess.DB(), edges, false) {
		if seen.Has(a.ID) {
			continue
		}
		if _, ok := a.Asset.(*oamorg.Organization); ok {
			seen.Insert(a.ID)
			out = append(out, a)
		}
	}

	return out
}
