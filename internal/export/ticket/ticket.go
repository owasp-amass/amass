// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package ticket says what Amass found as tickets: one for each kind of
// finding of a subject, or each known vulnerability, listing the assets
// it affects. The packages that hold a ticket system's API create and
// comment on them; this one makes no request.
package ticket

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/export"
)

const (
	// KeyPrefix begins every ticket's key: a ticket system is asked for
	// the ticket that carries the key, so that no ticket is made twice.
	KeyPrefix = "amass-"
	// maxListed is how many assets a ticket or a comment lists.
	maxListed = 200
	// maxSummary is how long a ticket's one-line summary may be.
	maxSummary = 250
)

// Ticket is one kind of finding of one subject, as a ticket says it.
type Ticket struct {
	// Key tells the ticket from every other: the same for the same rule
	// and subject in every export.
	Key     string
	Subject string
	// Rule is what the findings are cases of, Title what that is called,
	// and Severity the most severe of them.
	Rule, Title, Severity string
	Vulnerability         string
	// Detail says more when every finding says the same; AttackStep and
	// Fix are what an attacker does with the finding and what stops it.
	Detail, AttackStep, Fix string
	// Tactic is the MITRE ATT&CK tactic of the attack step, and
	// Techniques the techniques the findings open up, in order, each
	// once.
	Tactic     string
	Techniques []string
	// Assets are the assets affected, in order, each once; Unnamed is how
	// many more are affected that are not named.
	Assets  []string
	Unnamed int
	// Closes is set when the ticket system is set up to have Amass close
	// a ticket whose findings are gone, so that the ticket says so.
	Closes bool
}

// rank is a severity's place, most severe first.
var rank = map[string]int{export.SeverityHigh: 0, export.SeverityMedium: 1, export.SeverityLow: 2,
	export.SeverityInfo: 3}

// Tickets groups a subject's findings into tickets: those at least as
// severe as least (high when it is empty), one ticket a rule, most severe
// first and otherwise in the order the findings came. Give it every
// finding of the subject. It also returns the key of every rule the
// subject has a finding of, whatever its severity, so that a ticket below
// the floor is not taken for one whose findings are gone.
func Tickets(subjectType, subject string, findings []export.Finding, least string) ([]Ticket, map[string]bool, error) {
	if least = strings.ToLower(strings.TrimSpace(least)); least == "" {
		least = export.SeverityHigh
	}
	floor, ok := rank[least]
	if !ok {
		return nil, nil, fmt.Errorf("severity %q: use high, medium, low or info", least)
	}
	all := map[string]bool{}
	byRule := map[string]*Ticket{}
	details := map[string]map[string]bool{}
	var rules []string
	for i, n := range export.Identify(subjectType, subject, findings) {
		f := findings[i]
		all[Key(subjectType, subject, n.Rule)] = true
		if r, known := rank[f.Severity]; !known || r > floor {
			continue
		}
		t := byRule[n.Rule]
		if t == nil {
			t = &Ticket{Key: Key(subjectType, subject, n.Rule), Subject: subject, Rule: n.Rule, Title: f.Title,
				Severity: f.Severity, Vulnerability: strings.ToUpper(strings.TrimSpace(f.Vulnerability)),
				AttackStep: f.AttackStep, Fix: f.Fix, Tactic: f.Tactic}
			byRule[n.Rule], details[n.Rule] = t, map[string]bool{}
			rules = append(rules, n.Rule)
		}
		if rank[f.Severity] < rank[t.Severity] {
			t.Severity = f.Severity
		}
		details[n.Rule][f.Detail] = true
		t.Detail = f.Detail
		t.Techniques = append(t.Techniques, f.Techniques...)
		switch {
		case n.Asset == "":
			t.Unnamed += max(f.Count, 1)
		case f.Via != "" && n.Kind == "software":
			t.Assets = append(t.Assets, n.Asset+" on "+f.Via)
		default:
			t.Assets = append(t.Assets, n.Asset)
		}
	}
	out := make([]Ticket, 0, len(rules))
	for _, rule := range rules {
		t := byRule[rule]
		// a detail is the ticket's only when every finding gives the same
		if len(details[rule]) != 1 {
			t.Detail = ""
		}
		sort.Strings(t.Assets)
		t.Assets = unique(t.Assets)
		sort.Strings(t.Techniques)
		t.Techniques = unique(t.Techniques)
		out = append(out, *t)
	}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Severity] < rank[out[j].Severity] })
	return out, all, nil
}

// Key is the key of the ticket of a rule and a subject.
func Key(subjectType, subject, rule string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{subjectType, strings.ToLower(subject), rule}, "\x00")))
	return KeyPrefix + hex.EncodeToString(sum[:8])
}

// unique drops the repeats of a sorted list.
func unique(sorted []string) []string {
	out := sorted[:0]
	for i, v := range sorted {
		if i == 0 || v != sorted[i-1] {
			out = append(out, v)
		}
	}
	return out
}

// Summary is the ticket's one line: what was found, and for whom.
func (t Ticket) Summary() string {
	head := t.Title
	if t.Vulnerability != "" {
		head = t.Vulnerability + ": " + t.Title
	}
	line := strings.Join(strings.Fields(head+" ("+t.Subject+")"), " ")
	if len(line) > maxSummary {
		line = strings.ToValidUTF8(line[:maxSummary], "")
	}
	return line
}

// State is what the ticket says of its assets, as a value that changes
// when they do: a ticket is commented on when it differs from what was
// last written.
func (t Ticket) State() string {
	sum := sha256.Sum256([]byte(strings.Join(t.Assets, "\x00") + "\x00" + fmt.Sprint(t.Unnamed)))
	return hex.EncodeToString(sum[:8])
}

// Paragraphs are what the ticket says before its list of assets.
func (t Ticket) Paragraphs() []string {
	out := []string{fmt.Sprintf("OWASP Amass reports this for %s. Severity: %s.", t.Subject, t.Severity)}
	for _, p := range []string{t.Detail, labeled("Attack step", t.AttackStep), labeled("Fix", t.Fix)} {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return append(out, t.Affected())
}

// Closing is what the ticket says after its list of assets.
func (t Ticket) Closing() string {
	if t.Closes {
		return "Amass adds a comment here when the affected assets change, and closes this ticket when it no " +
			"longer reports them. Key: " + t.Key
	}
	return "Amass adds a comment here when the affected assets change. It does not close or move this ticket. " +
		"Key: " + t.Key
}

func labeled(label, text string) string {
	if strings.TrimSpace(text) == "" {
		return ""
	}
	return label + ": " + text
}

// Affected says how many assets are affected, in a line.
func (t Ticket) Affected() string {
	switch {
	case len(t.Assets) == 0:
		return fmt.Sprintf("Affected: %d, not named.", t.Unnamed)
	case t.Unnamed > 0:
		return fmt.Sprintf("Affected: %d, and %d more that are not named.", len(t.Assets), t.Unnamed)
	}
	return fmt.Sprintf("Affected: %d.", len(t.Assets))
}

// Listed are the assets a ticket or a comment lists: at most maxListed,
// then a line that says how many more there are.
func (t Ticket) Listed() []string {
	if len(t.Assets) <= maxListed {
		return t.Assets
	}
	out := append([]string{}, t.Assets[:maxListed]...)
	return append(out, fmt.Sprintf("and %d more", len(t.Assets)-maxListed))
}

// Changed is the comment a ticket is given when its assets change.
func (t Ticket) Changed() string {
	return "OWASP Amass: the affected assets changed. " + t.Affected()
}

// Gone is the comment a ticket is given when its findings are gone, and
// GoneClosing the comment when Amass closes it for that.
const (
	Gone        = "OWASP Amass no longer reports this. It has not closed or moved this ticket."
	GoneClosing = "OWASP Amass no longer reports this, so it closes this ticket."
)
