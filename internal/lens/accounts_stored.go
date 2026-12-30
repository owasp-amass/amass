// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/semantics"
)

// Account statuses of a stored platform account (the username and code-host
// collectors): verified when its profile ties it to the footprint, a lead
// when it only shares a handle taken from the footprint.
const (
	AccountVerified = "verified"
	AccountLead     = "lead"
)

// storedPlatformTypes are the account types the collectors store for
// platform profiles.
var storedPlatformTypes = map[string]bool{
	semantics.PlatformProfileKind: true,
	"code_host_user":              true,
	"code_host_organization":      true,
}

// storedAccounts are the platform accounts stored for the footprint: those
// an owner holds (account), those whose handle was taken from one of its
// registered domains, email addresses or directory accounts (shares_username),
// and those a stored account's profile links.
func (s *scope) storedAccounts() []AccountEntry {
	g, ctx := s.w.graph, s.w.ctx
	seen := map[string]bool{}
	var queue []graph.Asset
	add := func(id string) {
		if seen[id] {
			return
		}
		seen[id] = true
		if a, err := g.GetAsset(ctx, id); err == nil && a.Type == "Account" &&
			storedPlatformTypes[graph.ContentString(a, "account_type")] {
			queue = append(queue, a)
		}
	}
	seeded := func(id string) {
		if rels, err := g.Edges(ctx, id, "in", "shares_username", time.Time{}); err == nil {
			for _, r := range rels {
				add(r.FromID)
			}
		}
	}

	for _, id := range s.order {
		if s.spent() {
			break
		}
		a := s.owned[id]
		switch a.Type {
		case "Account":
			add(a.ID)
			if graph.ContentString(a, "account_type") == "directory" {
				seeded(a.ID)
			}
		case "Organization", "Person":
			if rels, err := g.Edges(ctx, a.ID, "out", "account", time.Time{}); err == nil {
				for _, r := range rels {
					add(r.ToID)
				}
			}
		case "FQDN":
			if s.ownDomains[strings.ToLower(a.Key)] {
				seeded(a.ID)
			}
		case "Identifier":
			if graph.ContentString(a, "id_type") == "email" {
				seeded(a.ID)
			}
		}
	}
	// The profiles a stored account's profile links are seeded by it.
	for i := 0; i < len(queue) && !s.spent(); i++ {
		seeded(queue[i].ID)
	}

	out := make([]AccountEntry, 0, len(queue))
	for _, a := range queue {
		if e, ok := s.storedEntry(a); ok {
			out = append(out, e)
		}
	}
	return out
}

// RelevanceText describes a judgment of a lead: its answer, then who gave
// it, at what confidence and why, each when known.
func RelevanceText(answer, by string, confidence int, reason string) string {
	text := answer
	if by != "" {
		text += " by " + by
	}
	if confidence > 0 {
		text += " at " + strconv.Itoa(confidence)
	}
	if reason != "" {
		text += ": " + reason
	}
	return text
}

// storedEntry describes a stored platform account: its platform, handle,
// profile page and whether it is verified.
func (s *scope) storedEntry(a graph.Asset) (AccountEntry, bool) {
	g, ctx := s.w.graph, s.w.ctx
	prefix, _, _ := strings.Cut(graph.ContentString(a, "unique_id"), ":")
	p, ok := semantics.AccountPlatformByIDPrefix(prefix)
	handle := graph.ContentString(a, "username")
	if !ok || handle == "" {
		return AccountEntry{}, false
	}

	e := AccountEntry{Platform: p.Platform, Type: p.AccountType, Handle: handle, AccountID: a.ID,
		Status: AccountVerified, Seed: semantics.SeedOrganization}
	if rels, err := g.Edges(ctx, a.ID, "out", "profile_page", time.Time{}); err == nil && len(rels) > 0 {
		if u, err := g.GetAsset(ctx, rels[0].ToID); err == nil {
			e.URL, e.URLID = urlRaw(u), u.ID
		}
	}
	if ev, err := g.Evidence(ctx, a.ID, 50); err == nil {
		// An account the username collector found unverified and later
		// verified carries both values; verified wins. Accounts other
		// collectors store carry none, and are only stored when tied.
		if v := propertyValues(ev, "verified"); len(v) > 0 &&
			!slices.ContainsFunc(v, func(x string) bool { return strings.EqualFold(x, "true") }) {
			e.Status = AccountLead
		}
		if v := propertyValues(ev, "verified_by"); len(v) > 0 {
			e.VerifiedBy = v[0]
		}
		if v := propertyValues(ev, "tied_by"); e.Status == AccountLead && len(v) > 0 {
			e.TiedBy = v[0]
		}
		if v := propertyValues(ev, "seed_kind"); len(v) > 0 {
			e.Seed = v[0]
		}
		// what the main model judged of a lead it left a lead, or the rule
		// that left it one without asking
		if v := propertyValues(ev, "relevance"); e.Status == AccountLead && len(v) > 0 {
			e.RelevanceAnswer = v[0]
			if by := propertyValues(ev, "relevance_by"); len(by) > 0 {
				e.RelevanceBy = by[0]
			}
			if c := propertyValues(ev, "relevance_confidence"); len(c) > 0 {
				e.RelevanceConfidence, _ = strconv.Atoi(c[0])
			}
			var reason string
			if r := propertyValues(ev, "relevance_reason"); len(r) > 0 {
				reason = r[0]
			}
			e.Relevance = RelevanceText(e.RelevanceAnswer, e.RelevanceBy, e.RelevanceConfidence, reason)
		}
		if f := propertyValues(ev, "relevance_features"); e.Status == AccountLead && len(f) > 0 {
			_ = json.Unmarshal([]byte(f[0]), &e.RelevanceFeatures)
		}
	}
	return e, true
}
