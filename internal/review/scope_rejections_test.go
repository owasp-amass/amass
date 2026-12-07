// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"path/filepath"
	"testing"
)

// The model's own rejections are kept apart from a person's, and a
// rejection covers a candidate found again on no new signal only.
func TestModelRejectedScopeExpansions(t *testing.T) {
	j := &Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	model := DeciderReviewer("model example/decider")
	for _, e := range []ScopeExpansion{
		{OrgID: "org-1", Asset: "acme.com", Status: ProposalRejected, Reviewer: model,
			SignalIDs: []string{"allowed-origin"}},
		{OrgID: "org-1", Asset: "acme.net", Status: ProposalRejected, Reviewer: "jeff"},
		{OrgID: "org-1", Asset: "acme.org", Status: ProposalRejected, Reviewer: model},
		{OrgID: "org-1", Asset: "acme.org", Status: ProposalPending, Reviewer: "jeff"},
		{OrgID: "org-1", Asset: "acme.io", Status: ProposalRejected, Reviewer: ClassifierReviewer("h1")},
	} {
		if err := j.RecordScopeExpansion(e); err != nil {
			t.Fatal(err)
		}
	}

	r, err := j.ModelRejectedScopeExpansions()
	if err != nil {
		t.Fatal(err)
	}
	com, ok := r[ScopeExpansionID("org-1", "", "acme.com")]
	if !ok || len(r) != 2 {
		t.Fatalf("model rejected = %v", r)
	}
	if _, ok := r[ScopeExpansionID("org-1", "", "acme.io")]; !ok {
		t.Error("a classifier's rejection is a model's")
	}
	if !com.Covers([]string{"allowed-origin"}) || !com.Covers(nil) ||
		com.Covers([]string{"allowed-origin", "shared-analytics-id"}) {
		t.Error("covers")
	}
}
