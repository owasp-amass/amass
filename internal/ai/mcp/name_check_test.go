// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/review"
)

// Approving a one-word name as a person fails before the user is asked:
// it could not be written, and the user would approve for nothing. A full
// name is asked about as before.
func TestReviewRefusesASingleNameAsAPerson(t *testing.T) {
	fx := newOperatorFixture(t)
	fx.op.Approvals = &ApprovalLinks{BaseURL: fx.url}
	single := review.NameKindProposal{ID: review.NameKindProposalID("file-1", "author", "Paul"), RecordID: "file-1",
		RecordType: "File", Label: "author", Name: "Paul"}
	full := review.NameKindProposal{ID: review.NameKindProposalID("file-2", "author", "Pat Lee"), RecordID: "file-2",
		RecordType: "File", Label: "author", Name: "Pat Lee"}
	if _, err := fx.op.Journal.SubmitNameKinds([]review.NameKindProposal{single, full}); err != nil {
		t.Fatal(err)
	}
	cs := connect(t, fx.url, operatorToken, nil)

	text, isErr := call(t, cs, ToolReviewProposal, map[string]any{"proposal_id": single.ID, "decision": "approve",
		"as": "person"})
	if !isErr || !strings.Contains(text, "does not read as a person's name") || strings.Contains(text, "approval_url") {
		t.Errorf("a single name as a person = %s", text)
	}
	text, isErr = call(t, cs, ToolReviewProposal, map[string]any{"proposal_id": full.ID, "decision": "approve",
		"as": "person"})
	if isErr || !strings.Contains(text, "approval_url") {
		t.Errorf("a full name as a person = %s", text)
	}
	// as an organization, a single word is fine
	text, isErr = call(t, cs, ToolReviewProposal, map[string]any{"proposal_id": single.ID, "decision": "approve",
		"as": "organization"})
	if isErr || !strings.Contains(text, "approval_url") {
		t.Errorf("a single name as an organization = %s", text)
	}
}
