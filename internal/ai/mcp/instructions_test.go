// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"strings"
	"testing"
)

// The tool descriptions say what one tool does; how the tools work together,
// and the rules an agent keeps with every one of them, are in the operator
// instructions alone. Shortening them must not drop a rule or a step.
func TestOperatorInstructionsKeepEveryRule(t *testing.T) {
	rules := map[string]string{
		"use the tools before declining":     "rather than declining",
		"give the approval link":             "approval_url you must give them",
		"never decide for the user":          "Never approve, reject or retract on their behalf",
		"ask before a change":                "ask before any change",
		"explain the evidence":               "explain the evidence with get_evidence and walk_relations",
		"no keys in the chat":                "Never ask the user to type a key into the chat",
		"no credentials in a configuration":  "never put data source credentials in a configuration",
		"show the plan first":                "Show the user the plan's scope and effects",
		"prefer passive":                     "Prefer passive",
		"active needs authorization":         "needs the user's authorization to test them",
		"expansion only when asked":          "only when the user asks for it",
		"never enumerate a phone or address": "never the phone or address itself",
		"a run can join a job":               "joined true",
		"stop ends this server's part":       "ends only this server's part",
		"watches are bounded":                "at most every 6 hours",
		"present pending proposals":          "pending_proposals",
		"tell what the AI applied":           "applied_by_ai",
		"watch only when asked":              "Watch only when asked",
		"documents are not kept":             "the database keeps no copy",
		"document text stays with its model": "The document text goes only to that model",
		"contributions are approved exactly": "The user approves the exact list",
		"configuration changes are shown":    "masked diff",
	}
	for rule, words := range rules {
		if !strings.Contains(operatorInstructions, words) {
			t.Errorf("the operator instructions lost a rule (%s): %q", rule, words)
		}
	}

	// every tool only an operator has is named, so an agent knows where
	// each fits
	for _, name := range []string{ToolPlanEnumeration, ToolStartEnumeration, ToolEnumerationStatus,
		ToolStopEnumeration, ToolScopeView, ToolListProposals, ToolWatchDecisions, ToolReviewProposal,
		ToolDataSources, ToolDataSourceKey, ToolWatchTarget, ToolListWatches, ToolStopWatch, ToolReadDocuments,
		ToolContribute, ToolExportCheck, ToolDescribeConfig, ToolValidateConfig, ToolApplyConfig, ToolQueryStats} {
		if !strings.Contains(operatorInstructions, name) {
			t.Errorf("the operator instructions do not name %s", name)
		}
	}
}
