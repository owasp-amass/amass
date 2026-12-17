// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package viz

import (
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// The correlation view puts each domain in one ring: in scope over every
// decision, then the latest decision, then the lens's own finds as
// candidates; each signal is an edge from the organization.
func TestCorrelationGraph(t *testing.T) {
	org := graph.Asset{ID: "o1", Type: "Organization", Content: map[string]any{"name": "Acme Corporation"}}
	at := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	report := lens.RelatedDomainsReport{OrgID: "o1", Org: "Acme Corporation", OwnDomains: []string{"acme.com"},
		Domains: []lens.HorizontalDomain{
			{Domain: "acme.net", Confidence: 70, SignalIDs: []string{"dmarc-reports-to"}},
			{Domain: "acme-labs.example", Confidence: 45, SignalIDs: []string{"shared-name-server"}},
		}}
	expansions := []review.ScopeExpansion{
		{ID: "x1", OrgID: "o1", Asset: "acme.org", Confidence: 96, SignalIDs: []string{"cert-subject-org"},
			Status: review.ProposalApplied, At: at},
		{ID: "x2", OrgID: "o1", Asset: "acme.net", Confidence: 70, SignalIDs: []string{"shared-registrant-org"},
			Status: review.ProposalPending, At: at},
		{ID: "x3", Org: "acme corporation", Asset: "acme.biz", SignalIDs: []string{"shared-name-server"},
			Status: review.ProposalPending, At: at},
		// rejected after it was proposed: the later decision places it
		{ID: "x4", OrgID: "o1", Asset: "acme.biz", Status: review.ProposalRejected, At: at.Add(time.Hour)},
		// a decision on an in-scope domain leaves it in scope
		{ID: "x5", OrgID: "o1", Asset: "acme.com", Status: review.ProposalRejected, At: at},
		// another organization's and another type's are not drawn
		{ID: "x6", OrgID: "o2", Asset: "other.example", Status: review.ProposalApplied, At: at},
		{ID: "x7", OrgID: "o1", AssetType: "Netblock", Asset: "192.0.2.0/24", Status: review.ProposalApplied, At: at},
	}

	nodes, edges := CorrelationGraph(org, report, expansions)
	ring := map[string]string{}
	for _, n := range nodes {
		ring[n.Label] = n.Ring
	}
	want := map[string]string{"Acme Corporation": RingOrganization, "acme.com": RingInScope,
		"acme.org": RingAdmitted, "acme.net": RingCandidate, "acme-labs.example": RingCandidate,
		"acme.biz": RingRejected}
	if len(ring) != len(want) {
		t.Errorf("rings = %v", ring)
	}
	for d, r := range want {
		if ring[d] != r {
			t.Errorf("%s is in ring %q, want %q", d, ring[d], r)
		}
	}
	// nodes go out ring by ring
	for i := 1; i < len(nodes); i++ {
		if indexOf(nodes[i].Ring) < indexOf(nodes[i-1].Ring) {
			t.Fatalf("nodes out of ring order: %+v", nodes)
		}
	}

	// acme.net is found by both its signals; acme.com, with none, by one
	// edge of the view's own
	var net, own int
	for _, e := range edges {
		switch nodes[e.To].Label {
		case "acme.net":
			net++
			if e.From != 0 || e.Kind == "" {
				t.Errorf("edge %+v", e)
			}
		case "acme.com":
			own++
		}
	}
	if net != 2 || own != 1 {
		t.Errorf("acme.net edges %d, acme.com edges %d", net, own)
	}

	m := MermaidCorrelation(nodes, edges)
	if !strings.HasPrefix(m, "flowchart LR\n") || !strings.Contains(m, `org["Acme Corporation"]`) ||
		!strings.Contains(m, `candidate["candidate (2)"]`) || !strings.Contains(m, `-->|"dmarc-reports-to (1)"| candidate`) {
		t.Errorf("mermaid:\n%s", m)
	}
}

func indexOf(ring string) int {
	for i, r := range Rings {
		if r == ring {
			return i
		}
	}
	return -1
}
