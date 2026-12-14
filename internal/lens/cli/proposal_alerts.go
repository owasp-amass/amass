// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/alert"
)

// proposalSubjectType keys what each destination was told of proposals,
// apart from what it was told of any subject's findings.
const proposalSubjectType = "review"

// proposalSeverity is how pressing a proposal is, as an alert says it:
// high for what settles which organization is which, medium for what
// brings in assets and for a sure proposal, low for the rest, and info for
// a merge the enumeration applies itself.
func proposalSeverity(x rankedRecord) string {
	switch x.rank {
	case rankSettles:
		return export.SeverityHigh
	case rankAdds:
		return export.SeverityMedium
	case rankAtRunEnd:
		return export.SeverityInfo
	}
	if x.rec.scored && x.rec.sure >= 0.8 {
		return export.SeverityMedium
	}
	return export.SeverityLow
}

// proposalSeverities are the severities, most severe first.
var proposalSeverities = []string{export.SeverityHigh, export.SeverityMedium, export.SeverityLow, export.SeverityInfo}

// proposalItems gives the proposals awaiting a decision as alert items, most
// pressing first: those at least as severe as least (low when it is empty,
// which leaves out the merges the enumeration applies itself), and every
// pending proposal's ID, so that one below the floor is not taken for one
// that was decided.
func proposalItems(ranked []rankedRecord, least string) ([]alert.Item, map[string]bool, error) {
	if least = strings.ToLower(strings.TrimSpace(least)); least == "" {
		least = export.SeverityLow
	}
	floor := -1
	for i, s := range proposalSeverities {
		if s == least {
			floor = i
		}
	}
	if floor < 0 {
		return nil, nil, fmt.Errorf("severity %q: use %s", least, strings.Join(proposalSeverities, ", "))
	}

	all := make(map[string]bool, len(ranked))
	var items []alert.Item
	for _, x := range ranked {
		all[x.rec.id] = true
		severity := proposalSeverity(x)
		rank := 0
		for i, s := range proposalSeverities {
			if s == severity {
				rank = i
			}
		}
		if rank > floor {
			continue
		}
		items = append(items, alert.Item{Fingerprint: x.rec.id, Severity: severity, Rule: x.kind.name,
			Title: x.kind.name + " " + x.rec.id, Asset: x.reason(), Detail: strings.TrimSpace(x.text),
			Fix: decideCommand(x.rec.id) + ", or amass review reject " + x.rec.id + " (amass review next for each in turn)"})
	}
	return items, all, nil
}

// exportProposalAlerts tells each destination -to names of the proposals
// newly awaiting a person's decision, most pressing first, and, where the
// destination resolves (PagerDuty), of those it was told of that were
// decided since. What each was told is remembered apart from any subject's
// findings. Without -apply it says what it would send and sends nothing.
func exportProposalAlerts(ctx context.Context, g familyGraph, req exportRequest, d delivery) error {
	if req.journal == nil {
		return errors.New("-journal required")
	}
	ranked, _, err := rankPending(req.journal, StoredIn(ctx, g))
	if err != nil {
		return err
	}
	run := alertRun{subject: alert.ProposalSubject, subjectType: proposalSubjectType, at: time.Now(),
		apply: req.apply, to: req.alerter}
	if run.items, run.all, err = proposalItems(ranked, req.minSeverity); err != nil {
		return err
	}
	if run.memory, err = alert.Open(req.memory); err != nil {
		return err
	}
	return run.announceEach(ctx, req, d)
}
