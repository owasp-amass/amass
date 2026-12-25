// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"

	"github.com/owasp-amass/amass/v5/internal/explore"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// assetAnswer is an asset's details with, for an organization, the
// questions that wait about how others relate to it.
type assetAnswer struct {
	explore.AssetDetail
	Asked []askedOrg `json:"asked,omitempty"`
}

// askedOrg is an organization a waiting question asks about, with another.
type askedOrg struct {
	lens.RelatedOrg
	// Proposal is the ID of the question.
	Proposal string `json:"proposal"`
}

// askedAbout are the waiting questions about an organization.
func (v *VizLinks) askedAbout(ctx context.Context, d explore.AssetDetail) []askedOrg {
	if d.Organizations == nil || v.Journal == nil {
		return nil
	}
	all, err := v.Journal.OrgQuestions()
	if err != nil {
		return nil
	}
	var out []askedOrg
	for _, q := range all {
		other := q.OtherID
		if other == d.Asset.ID {
			other = q.SubjectID
		} else if q.SubjectID != d.Asset.ID {
			continue
		}
		if q.Status != review.ProposalPending {
			continue
		}
		if a, err := v.Runner.Graph.GetAsset(ctx, other); err == nil {
			out = append(out, askedOrg{lens.RelatedOrg{ID: a.ID, Label: graph.AssetLabel(a)}, q.ID})
		}
	}
	return out
}
