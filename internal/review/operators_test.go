// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// The registrant of the networks an organization operates is proposed,
// for review, as its parent, and the proposal reads as one.
func TestOperatorProposals(t *testing.T) {
	parent := graph.Asset{ID: "1", Type: "Organization", Content: map[string]any{"name": "acme holdings"}}
	cloud := graph.Asset{ID: "2", Type: "Organization", Content: map[string]any{"name": "acme cloud"}}
	got := OperatorProposals([]lens.OperatorParent{{Operator: cloud, Registrant: parent,
		Networks: []string{"198.51.100.0/24", "203.0.113.0/24", "192.0.2.0/24"}, Count: 3, Read: 4}})
	if len(got) != 1 {
		t.Fatalf("%d proposals", len(got))
	}
	p := got[0]
	if p.Kind != ProposalKindSubsidiary || p.Decision != lens.GapReview || p.Edge.FromID != "1" ||
		p.Edge.Label != "subsidiary" || p.Edge.ToID != "2" || !strings.HasPrefix(p.ID, "own-") ||
		!strings.Contains(p.Evidence[0], "3 of the 4 networks acme cloud operates") ||
		p.Signals[0] != "operates networks registered to acme holdings (3 of 4)" {
		t.Errorf("the proposal: %+v", p)
	}
	text := FormatOwnershipEntries([]OwnershipEntry{{Proposal: p, Status: ProposalPending}})
	if !strings.Contains(text, "acme cloud is a subsidiary of acme holdings") {
		t.Errorf("as reviewed: %s", text)
	}
}
