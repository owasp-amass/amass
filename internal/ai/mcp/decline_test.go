// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/review"
)

func declineAt(t *testing.T, link string) string {
	t.Helper()
	resp, err := http.PostForm(link, url.Values{"decision": {"decline"}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return string(body)
}

// Declining to approve a proposal at its link rejects it, as reject would,
// also after a restart; declining an enumeration only discards it.
func TestDeclineRejectsTheProposal(t *testing.T) {
	fx := newOperatorFixture(t)
	path := filepath.Join(t.TempDir(), "approvals.json")
	fx.op.Approvals = &ApprovalLinks{BaseURL: fx.url, Path: path}
	for _, d := range []string{"acme-one.example", "acme-two.example"} {
		if err := fx.op.Journal.RecordScopeExpansion(review.ScopeExpansion{OrgID: "org-1", Org: "Acme",
			Asset: d, Confidence: 50, SignalIDs: []string{"code-host-website"},
			Status: review.ProposalPending}); err != nil {
			t.Fatal(err)
		}
	}
	cs := connect(t, fx.url, operatorToken, nil)
	linkFor := func(asset string) string {
		t.Helper()
		id := review.ScopeExpansionID("org-1", "", asset)
		text, isErr := call(t, cs, ToolReviewProposal, map[string]any{"proposal_id": id, "decision": "approve"})
		var out struct {
			URL string `json:"approval_url"`
		}
		if isErr || json.Unmarshal([]byte(text), &out) != nil || out.URL == "" {
			t.Fatalf("approve %s = %s", asset, text)
		}
		return out.URL
	}
	status := func(asset string) review.ScopeExpansion {
		t.Helper()
		all, err := fx.op.Journal.ScopeExpansions()
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range all {
			if e.Asset == asset {
				return e
			}
		}
		t.Fatalf("%s is gone", asset)
		return review.ScopeExpansion{}
	}

	body := declineAt(t, linkFor("acme-one.example"))
	if e := status("acme-one.example"); e.Status != review.ProposalRejected ||
		!strings.Contains(e.Reviewer, "approval link") || !strings.Contains(body, "Rejected") {
		t.Errorf("declined: %+v; page %s", e, body)
	}

	// the same after the server restarts with the same file
	link := linkFor("acme-two.example")
	fx.op.Approvals = &ApprovalLinks{BaseURL: fx.url, Path: path}
	body = declineAt(t, link)
	if e := status("acme-two.example"); e.Status != review.ProposalRejected || !strings.Contains(body, "Rejected") {
		t.Errorf("declined after a restart: %+v; page %s", e, body)
	}

	// an enumeration's decline decides nothing
	id := planID(t, cs, "example.net", "passive")
	text, _ := call(t, cs, ToolStartEnumeration, map[string]any{"target": "example.net", "plan_id": id})
	var out struct {
		URL string `json:"approval_url"`
	}
	if json.Unmarshal([]byte(text), &out) != nil || out.URL == "" {
		t.Fatalf("start = %s", text)
	}
	if body := declineAt(t, out.URL); !strings.Contains(body, "Nothing was done.") || fx.engine.count() != 0 {
		t.Errorf("declined enumeration: %s", body)
	}
}
