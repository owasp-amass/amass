// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"strconv"
	"strings"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/review"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// What the plugins that widen an enumeration's scope share about the review
// journal's scope expansions (review.ScopeExpansion): which assets such a
// record can name, what a person decided about them, and the evidence a
// person's approval is to the scope.

// ScopeExpansionType reports whether a scope expansion can name an asset of
// the type: a registered domain (FQDN), a netblock or an autonomous system.
func ScopeExpansionType(assetType string) bool {
	switch assetType {
	case string(oam.FQDN), string(oam.Netblock), string(oam.AutonomousSystem):
		return true
	}
	return false
}

// ScopeExpansionEntity returns the stored asset a scope expansion names: a
// registered domain by its name, a netblock by its CIDR or an autonomous
// system by its number. It is nil when the asset is not stored, or stored
// more than once, and for any other type.
func ScopeExpansionEntity(ctx context.Context, sess et.Session, assetType, asset string) *dbt.Entity {
	asset = strings.ToLower(strings.TrimSpace(asset))
	if asset == "" {
		return nil
	}

	var otype oam.AssetType
	var filter dbt.ContentFilters
	switch assetType {
	case string(oam.FQDN):
		otype, filter = oam.FQDN, dbt.ContentFilters{"name": asset}
	case string(oam.Netblock):
		otype, filter = oam.Netblock, dbt.ContentFilters{"cidr": asset}
	case string(oam.AutonomousSystem):
		n, err := strconv.Atoi(asset)
		if err != nil {
			return nil
		}
		otype, filter = oam.AutonomousSystem, dbt.ContentFilters{"number": n}
	default:
		return nil
	}

	ents, err := sess.DB().FindEntitiesByContent(ctx, otype, time.Time{}, 1, filter)
	if err != nil || len(ents) != 1 {
		return nil
	}
	return ents[0]
}

// ModelRejections returns the expansions a model or classifier rejected on
// its own, by ID (review.Journal.ModelRejectedScopeExpansions), or nil
// without a journal.
func ModelRejections(j *review.Journal) map[string]review.ScopeExpansion {
	if j == nil {
		return nil
	}
	out, _ := j.ModelRejectedScopeExpansions()
	return out
}

// PersonScopeDecisions are the scope expansions a person approved, which a
// run that finds the candidate again admits on that approval, those a
// person rejected or retracted, which no enumeration widens its scope to
// again, and those a person held for review by retracting the model's
// automatic rejection, which no model decides again. Each is by the
// expansion's ID (review.ScopeExpansionID).
func PersonScopeDecisions(j *review.Journal) (map[string]review.ScopeExpansion, map[string]bool, map[string]bool) {
	if j == nil {
		return nil, nil, nil
	}
	approved, _ := j.ApprovedScopeExpansions()
	declined, _ := j.DeclinedScopeExpansions()
	held, _ := j.HeldScopeExpansions()
	return approved, declined, held
}

// ReviewApproval is the evidence a person's approval of an expansion gives.
func ReviewApproval(e review.ScopeExpansion) et.AdmissionEvidence {
	return et.AdmissionEvidence{Signal: et.SignalReviewApproved, Strength: et.StrengthStrong,
		Detail: "approved in review by " + e.Reviewer}
}
