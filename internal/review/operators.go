// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"fmt"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// ProposalKindSubsidiary marks a proposal to record an organization as a
// subsidiary of another with a subsidiary relationship.
const ProposalKindSubsidiary = "subsidiary"

// OperatorProposals turns operators of networks another organization
// registered into proposals, for review, to record the registrant as the
// operator's parent: Registrant --subsidiary--> Operator. Two records of
// one company are a merge, not this, so a person decides each.
func OperatorProposals(found []lens.OperatorParent) []OwnershipProposal {
	now := time.Now().UTC()
	var out []OwnershipProposal
	for _, f := range found {
		edge := lens.ProposedEdge{FromID: f.Registrant.ID, FromType: "Organization",
			From: graph.AssetLabel(f.Registrant), Label: "subsidiary", RelationType: "SimpleRelation",
			ToID: f.Operator.ID, ToType: "Organization", To: graph.AssetLabel(f.Operator)}
		signal := fmt.Sprintf("operates networks registered to %s (%d of %d)", edge.From, f.Count, f.Read)
		evidence := []string{fmt.Sprintf("%d of the %d networks %s operates that a registry record names a "+
			"registrant for are registered to %s: %s", f.Count, f.Read, edge.To, edge.From,
			strings.Join(f.Networks, ", "))}
		out = append(out, OwnershipProposal{ID: ProposalID(edge), Kind: ProposalKindSubsidiary, Owner: edge.From,
			OwnerID: f.Registrant.ID, Asset: edge.To, AssetID: f.Operator.ID, AssetType: "Organization",
			Edge: edge, Decision: lens.GapReview, Signals: []string{signal}, Evidence: evidence, CreatedAt: now})
	}
	return out
}
