// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
)

// Which registry records are the organization's. Organizations are stored
// one record to a name, so every registration that names a company called
// the same hangs off the target: a namesake's address space, or a network
// somebody registered under the target's name. A name is not an identity.
// A caller that knows which records speak for the scope (a session, by its
// scope) says so, and a registration counts as the organization's only
// when its registrant contact is one of those, or shares something a
// namesake would not with one: a street address, a phone number, or a mail
// domain (that of one of its email addresses, or the domain it registers).
// Any other is listed on its name alone, as supporting evidence
// that waits for review (SigIPNetRegistrantName, SigASNRegistrantName), and
// nothing reached through it counts as the organization's: not the
// prefixes its autonomous system announces, nor the mail senders its
// domain declares.

// registrantDetailLabels are the relations from a registration contact to the
// details that tell one organization from a namesake.
var registrantDetailLabels = []string{"street_address", "phone", "id"}

// registrantDetails returns what identifies a registration contact beyond its
// organization's name: its street addresses and phone numbers, by asset,
// and the mail domains of its email addresses.
func registrantDetails(ctx context.Context, g graph.Graph, contactID string) (map[string]bool, error) {
	out := map[string]bool{}
	for _, label := range registrantDetailLabels {
		edges, err := g.Edges(ctx, contactID, "out", label, time.Time{})
		if err != nil {
			return nil, err
		}
		for _, e := range edges {
			if label != "id" {
				out[label+"\x00"+e.ToID] = true
				continue
			}
			id, err := g.GetAsset(ctx, e.ToID)
			if err != nil {
				continue
			}
			if _, domain, ok := strings.Cut(graph.ContentString(id, "id"), "@"); ok && domain != "" &&
				strings.EqualFold(graph.ContentString(id, "id_type"), "email") {
				out[mailDetail(domain)] = true
			}
		}
	}
	return out, nil
}

// mailDetail is the detail a mail domain gives: its registered domain, so
// noc@corp.acme.example matches a record of acme.example.
func mailDetail(domain string) string {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if apex := graph.RegisteredDomain(domain); apex != "" {
		domain = apex
	}
	return "mail\x00" + domain
}

// registeredDomains returns the domains the registrations a contact record
// is the registrant of register.
func registeredDomains(ctx context.Context, g graph.Graph, contactID string) ([]string, error) {
	records, err := g.Edges(ctx, contactID, "in", "registrant_contact", time.Time{})
	if err != nil {
		return nil, err
	}
	var out []string
	for _, re := range records {
		if rec, err := g.GetAsset(ctx, re.FromID); err == nil && rec.Type == "DomainRecord" {
			if d := graph.ContentString(rec, "domain"); d != "" {
				out = append(out, d)
			}
		}
	}
	return out, nil
}

// vouchedContacts reports, for each contact record that names the
// organization, whether its registrations are the organization's: speaks
// says so, or it shares a detail with a contact speaks vouches for. With no
// speaks every contact is: the caller knows no scope, and reports what
// every record of the name says.
func vouchedContacts(ctx context.Context, g graph.Graph, contacts []graph.Relation,
	speaks func(contactID string) bool) (map[string]bool, error) {
	vouched := map[string]bool{}
	if speaks == nil {
		for _, ce := range contacts {
			vouched[ce.FromID] = true
		}
		return vouched, nil
	}

	anchors := map[string]bool{}
	details := map[string]map[string]bool{}
	for _, ce := range contacts {
		if _, seen := details[ce.FromID]; seen {
			continue
		}
		d, err := registrantDetails(ctx, g, ce.FromID)
		if err != nil {
			return nil, err
		}
		details[ce.FromID] = d
		if speaks(ce.FromID) {
			vouched[ce.FromID] = true
			for k := range d {
				anchors[k] = true
			}
			// mail at a domain the contact registers is the organization's
			domains, err := registeredDomains(ctx, g, ce.FromID)
			if err != nil {
				return nil, err
			}
			for _, domain := range domains {
				anchors[mailDetail(domain)] = true
			}
		}
	}
	for id, d := range details {
		if vouched[id] {
			continue
		}
		for k := range d {
			if anchors[k] {
				vouched[id] = true
				break
			}
		}
	}
	return vouched, nil
}
