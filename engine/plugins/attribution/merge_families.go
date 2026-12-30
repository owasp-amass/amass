// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attribution

import (
	"context"
	"log/slog"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v6/internal/lens"
	"github.com/owasp-amass/amass/v6/internal/review"
)

// websiteUnits asks how the organizations whose website is part of another
// organization's site relate to it: its library and its foundation, most
// often. Nothing is applied automatically.
func (t *tracker) websiteUnits(ctx context.Context, adapter oamrepo.Adapter, ids []string) {
	found, err := lens.FindWebsiteUnits(ctx, adapter, ids)
	if err == nil {
		var added []review.OwnershipProposal
		added, err = t.journal.SubmitOwnership(review.WebsiteUnitProposals(found))
		if len(added) > 0 {
			t.sess.Log().Info("AI search found organizations whose website is part of another's, for review",
				"proposals", len(added), "journal", t.journal.Path, slog.Group("plugin", "name", t.p.name))
		}
	}
	if err != nil {
		t.sess.Log().Error("AI search for organizations on another's website failed", "error", err,
			slog.Group("plugin", "name", t.p.name))
	}
}

// recordWebsiteUnits asks it for every organization the run touched, at its
// end, when each has its website and its address.
func (t *tracker) recordWebsiteUnits(ctx context.Context, adapter oamrepo.Adapter) {
	t.mu.Lock()
	ids := make([]string, 0, len(t.allOrgs))
	for id := range t.allOrgs {
		ids = append(ids, id)
	}
	t.mu.Unlock()
	t.websiteUnits(ctx, adapter, ids)
}

// recordFamilies records, for each enumerated domain, the departments of
// its organization family as org_unit proposals and its same-institution
// organizations as merge proposals. Neither is applied automatically.
func (t *tracker) recordFamilies(ctx context.Context, adapter oamrepo.Adapter) {
	for _, d := range t.sess.Config().Domains() {
		res, err := adapter.ResolveAsset(ctx, graph.AssetSelector{Type: "FQDN", Field: "name", Value: d}, 2)
		if err != nil || len(res.Candidates) != 1 {
			continue
		}

		r, err := lens.FindOrganizationFamily(ctx, adapter, res.Candidates[0].Asset)
		if err != nil {
			t.sess.Log().Error("AI family search failed", "domain", d, "error", err,
				slog.Group("plugin", "name", t.p.name))
			continue
		}

		units, merges, err := review.SubmitFamily(t.journal, r)
		if err != nil {
			t.sess.Log().Error("AI family search could not record proposals", "domain", d, "error", err,
				slog.Group("plugin", "name", t.p.name))
			continue
		}
		if units+merges > 0 {
			t.sess.Log().Info("AI family search left proposals for review", "domain", d, "departments", units,
				"merges", merges, "journal", t.journal.Path, slog.Group("plugin", "name", t.p.name))
		}
	}

	t.recordAdmittedFamilies(ctx, adapter)
}

// recordAdmittedFamilies reads the families of the domains the scope
// expansion admitted, as recordFamilies reads the enumerated ones, and
// records their departments and the organizations whose official website
// they are as units of the organization they were admitted for
// (review.AdmittedFamilyProposals). Nothing is applied automatically.
func (t *tracker) recordAdmittedFamilies(ctx context.Context, adapter oamrepo.Adapter) {
	applied, err := t.journal.AppliedScopeExpansions()
	if err != nil {
		return
	}
	given := map[string]bool{}
	for _, d := range t.sess.Config().Domains() {
		given[strings.ToLower(d)] = true
	}
	seen := map[string]bool{}
	for _, e := range applied {
		d := strings.ToLower(e.Asset)
		if e.Kind() != review.DefaultScopeAssetType || given[d] || seen[e.OrgID+"|"+d] {
			continue
		}
		seen[e.OrgID+"|"+d] = true

		res, err := adapter.ResolveAsset(ctx, graph.AssetSelector{Type: "FQDN", Field: "name", Value: d}, 2)
		if err != nil || len(res.Candidates) != 1 {
			continue
		}
		r, err := lens.FindOrganizationFamily(ctx, adapter, res.Candidates[0].Asset)
		if err != nil {
			continue
		}
		units, err := review.SubmitAdmittedFamily(t.journal, r, e.OrgID, e.Org)
		if err != nil {
			t.sess.Log().Error("AI family search could not record proposals", "domain", d, "error", err,
				slog.Group("plugin", "name", t.p.name))
			continue
		}
		if units > 0 {
			t.sess.Log().Info("AI family search left proposals for review", "domain", d, "admitted_for", e.Org,
				"departments", units, "journal", t.journal.Path, slog.Group("plugin", "name", t.p.name))
		}
	}
}
