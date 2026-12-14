// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/alert"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// The proposals become items most pressing first, with a severity for how
// pressing each is; the merge the enumeration applies itself is below the
// default floor but still counted as pending.
func TestProposalItems(t *testing.T) {
	j := rankedJournal(t)
	ranked, _, err := rankPending(j, nil)
	if err != nil {
		t.Fatal(err)
	}
	items, all, err := proposalItems(ranked, "")
	if err != nil {
		t.Fatal(err)
	}
	var severities []string
	for _, it := range items {
		severities = append(severities, it.Severity)
	}
	want := []string{export.SeverityHigh, export.SeverityMedium, export.SeverityMedium, export.SeverityLow,
		export.SeverityLow}
	if !slices.Equal(severities, want) {
		t.Errorf("severities = %v, want %v", severities, want)
	}
	if len(all) != len(ranked) || !all["dup-run"] {
		t.Errorf("all = %v", all)
	}
	if items[0].Fingerprint != "dup-acme" || !strings.Contains(items[0].Headline(), "settles which organization") ||
		!strings.Contains(items[0].Fix, "amass review approve dup-acme") {
		t.Errorf("first item = %+v", items[0])
	}

	if high, _, err := proposalItems(ranked, "high"); err != nil || len(high) != 1 {
		t.Errorf("high = %d items, %v", len(high), err)
	}
	if _, _, err := proposalItems(ranked, "urgent"); err == nil {
		t.Error("a severity that is not one was accepted")
	}
	if got := alert.Heading(alert.ProposalSubject, 5); got != "OWASP Amass: 5 new proposals awaiting review" {
		t.Errorf("heading = %q", got)
	}
}

// A destination is told of each new proposal once, remembered apart from
// any subject, and of a proposal decided since, where it resolves.
func TestProposalAlerts(t *testing.T) {
	j := rankedJournal(t)
	to := &fakeAlerter{resolves: true}
	var out, errout bytes.Buffer
	d := delivery{to: "pagerduty", out: &out, errout: &errout}
	req := exportRequest{operation: "export-alerts", proposals: true, journal: j, apply: true, alerter: to,
		memory: filepath.Join(t.TempDir(), "alerts.json")}

	if err := exportProposalAlerts(context.Background(), nil, req, d); err != nil {
		t.Fatal(err)
	}
	if len(to.sent) != 5 || to.sent[0] != "dup-acme" {
		t.Fatalf("sent = %v", to.sent)
	}

	out.Reset()
	if err := exportProposalAlerts(context.Background(), nil, req, d); err != nil ||
		!strings.Contains(out.String(), "Nothing new") || len(to.sent) != 5 {
		t.Errorf("a second run: %v, sent %v\n%s", err, to.sent, out.String())
	}

	// the scope expansion is decided, and resolved where it was sent
	var expansion string
	for _, id := range to.sent {
		if review.IsScopeExpansion(id) {
			expansion = id
		}
	}
	if err := decideScopeExpansion(j, expansion, review.ProposalRejected, "jeff", &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if err := exportProposalAlerts(context.Background(), nil, req, d); err != nil ||
		!slices.Equal(to.resolved, []string{expansion}) {
		t.Errorf("after a decision: %v, resolved %v", err, to.resolved)
	}

	// without -apply nothing is sent
	quiet := &fakeAlerter{}
	req.apply, req.alerter = false, quiet
	req.memory = filepath.Join(t.TempDir(), "alerts.json")
	out.Reset()
	if err := exportProposalAlerts(context.Background(), nil, req, d); err != nil || len(quiet.sent) != 0 ||
		!strings.Contains(out.String(), "add -apply to send") {
		t.Errorf("a preview: %v, sent %v\n%s", err, quiet.sent, out.String())
	}
}
