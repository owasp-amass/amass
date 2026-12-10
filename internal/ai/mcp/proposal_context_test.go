// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	lenscli "github.com/owasp-amass/amass/v5/internal/lens/cli"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// The user asked to decide a proposal is shown what approving and declining
// do, the proposal's evidence, and what the database holds about its
// assets: what each is, its relationships and who recorded it.
func TestReviewDetail(t *testing.T) {
	g := graphtest.SampleGraph()
	g.EvidenceByID = map[string][]graph.Evidence{"a": {{ID: "t1", SubjectID: "a", Collector: "ROR"}}}
	j := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	if _, err := j.SubmitDuplicates([]review.DuplicateProposal{{ID: "dup-a", Survivor: "Acme",
		SurvivorID: "a", Duplicate: "Acme Inc", DuplicateID: "b", Score: 0.35, Decision: "propose",
		Signals: []string{"shared website acme.example"}}}); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	text := reviewDetail(ctx, j, g, "dup-a", lenscli.DecisionApprove, false, "")
	for _, want := range []string{"Approving merges the duplicate", "Declining rejects the proposal",
		"merge Acme Inc [b] into Acme [a]", "shared website acme.example", "[a]", "--website--> FQDN",
		"<--website-- Organization", "--port--> Service", "recorded by: ROR"} {
		if !strings.Contains(text, want) {
			t.Errorf("detail lacks %q:\n%s", want, text)
		}
	}

	if text := reviewDetail(ctx, j, g, "dup-a", lenscli.DecisionRetract, false, ""); !strings.Contains(text,
		"Approving undoes") || !strings.Contains(text, "Declining leaves it as it is") {
		t.Errorf("retraction detail:\n%s", text)
	}
	if text := reviewDetail(ctx, j, g, "dup-z", lenscli.DecisionApprove, false, ""); text != "" {
		t.Errorf("an unknown proposal has a detail:\n%s", text)
	}
}

// A collected label is cut short in the detail.
func TestAssetContextClipsLabels(t *testing.T) {
	long := strings.Repeat("é", contextLabel)
	g := graphtest.FakeGraph{Assets: map[string]graph.Asset{"x": {ID: "x", Type: "FQDN", Key: long}}}
	lines := assetContext(context.Background(), g)("x")
	if len(lines) != 1 || len(lines[0]) > contextLabel+40 || !strings.Contains(lines[0], "…") {
		t.Errorf("lines = %q", lines)
	}
	if lines := assetContext(context.Background(), g)("missing"); lines != nil {
		t.Errorf("a missing asset is described: %q", lines)
	}
}
