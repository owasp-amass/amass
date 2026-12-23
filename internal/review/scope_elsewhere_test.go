// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"path/filepath"
	"strings"
	"testing"
)

// A pending expansion says how the same asset was decided for another
// organization, and the note is never recorded with it.
func TestPendingExpansionShowsDecisionsElsewhere(t *testing.T) {
	j := &Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	for _, e := range []ScopeExpansion{
		{OrgID: "org-1", Org: "Acme", Asset: "acme.org", Status: ProposalRejected,
			Reviewer: "amass-ai (model ollama/qwen3:30b)",
			Advice:   &ScopeAdvice{Model: "m", Decision: ScopeAdviceReject, Reason: "another company's site"}},
		{OrgID: "org-2", Org: "Example Labs", Asset: "Acme.org", Status: ProposalPending},
		{OrgID: "org-2", Org: "Example Labs", Asset: "acme.net", Status: ProposalPending},
	} {
		if err := j.RecordScopeExpansion(e); err != nil {
			t.Fatal(err)
		}
	}

	pending, err := j.PendingScopeExpansions()
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 2 || len(pending[0].Elsewhere) != 1 || len(pending[1].Elsewhere) != 0 {
		t.Fatalf("pending = %+v", pending)
	}
	text := FormatScopeExpansions(pending[:1])
	if !strings.Contains(text, "the same asset was rejected for Acme by amass-ai") ||
		!strings.Contains(text, "another company's site") {
		t.Errorf("text:\n%s", text)
	}

	if err := j.RecordScopeExpansion(pending[0]); err != nil {
		t.Fatal(err)
	}
	hist, err := j.History()
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range hist {
		if strings.Contains(string(raw), "elsewhere") {
			t.Errorf("the note was recorded: %s", raw)
		}
	}
}
