// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	lenscli "github.com/owasp-amass/amass/v6/internal/lens/cli"
	"github.com/owasp-amass/amass/v6/internal/review"
)

// The pending list says what the AI decided on its own, so a list of what
// awaits the user does not read as all there is to review; a person's own
// decision is not counted, and with none of the AI's it says nothing.
func TestPendingNotesWhatTheAIDecided(t *testing.T) {
	j := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	if note := appliedNote(j, nil, lenscli.ProposalPage{}); note != "" {
		t.Errorf("an empty journal gave %q", note)
	}

	for _, e := range []review.ScopeExpansion{
		{OrgID: "org-1", Org: "Acme", Asset: "acme-arts.example", Status: review.ProposalRejected,
			Reviewer: "amass-ai (model test)", DecidedConfidence: 93},
		{OrgID: "org-1", Org: "Acme", Asset: "acme-shop.example", Status: review.ProposalApplied,
			Reviewer: "amass-ai (classifier h-1)", DecidedConfidence: 91},
		{OrgID: "org-1", Org: "Acme", Asset: "acme.example", Status: review.ProposalRejected, Reviewer: "jeff"},
	} {
		if err := j.RecordScopeExpansion(e); err != nil {
			t.Fatal(err)
		}
	}

	note := appliedNote(j, nil, lenscli.ProposalPage{})
	for _, want := range []string{"decided 2 on its own (1 applied, 1 rejected)", "applied true"} {
		if !strings.Contains(note, want) {
			t.Errorf("note lacks %q: %s", want, note)
		}
	}

	// it counts what the list of applied decisions shows: not one about an
	// asset no longer stored
	if note := appliedNote(j, func(string) bool { return false }, lenscli.ProposalPage{}); note != "" {
		t.Errorf("decisions about assets that are gone were counted: %s", note)
	}

	// nor one of another target's enumerations, when the list is of one's
	none := lenscli.ProposalPage{Keep: func(time.Time) bool { return false }}
	if note := appliedNote(j, nil, none); note != "" {
		t.Errorf("decisions the list leaves out were counted: %s", note)
	}
}
