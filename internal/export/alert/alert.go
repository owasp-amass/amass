// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package alert says what Amass found to people: the findings of a
// subject as the items a chat channel or a paging service is told, and
// the memory of what each was already told, so that nothing is said
// twice. The packages under it send the items; this one makes no request.
package alert

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
)

// DefaultSeverity is the least severe finding an alert is sent for when
// none is named: an alert interrupts someone.
const DefaultSeverity = export.SeverityHigh

// Item is one finding about one asset, as an alert says it.
type Item struct {
	// Fingerprint tells the finding from every other, and is the same in
	// every export (export.Identify).
	Fingerprint string
	Severity    string
	Title       string
	// Asset is what the finding is about, as it may be written, and Via
	// what it is reached through; an asset that is never named is empty.
	Asset, Via string
	// Rule is what the finding is a case of, and Kind the lens's name for
	// what was found (declared_subprocessor, remote_access).
	Rule, Vulnerability string
	Kind                string
	Detail, Fix         string
	// Count is how many the finding stands for when it names no asset.
	Count int
}

// Headline says the item in a line: what was found, and the asset.
func (i Item) Headline() string {
	head := i.Title
	if i.Vulnerability != "" {
		head = strings.ToUpper(i.Vulnerability)
		if i.Asset != "" {
			head += " in " + i.Asset
		}
		if i.Via != "" {
			head += " on " + i.Via
		}
	} else if i.Asset != "" {
		head += ": " + i.Asset
	}
	if i.Count > 0 {
		head += fmt.Sprintf(" (%d)", i.Count)
	}
	return head
}

// severities are the severities of a finding, most severe first.
var severities = []string{export.SeverityHigh, export.SeverityMedium, export.SeverityLow, export.SeverityInfo}

// severityRank is a severity's place in severities; one that is not a
// severity comes last.
func severityRank(severity string) int {
	for i, s := range severities {
		if s == severity {
			return i
		}
	}
	return len(severities)
}

// Items gives a subject's findings as items: those at least as severe as
// least (DefaultSeverity when it is empty), most severe first and
// otherwise in the order they came; and the fingerprint of every finding,
// whatever its severity, so that a finding below the floor is not taken
// for one that is gone. Give it every finding of the subject.
func Items(subjectType, subject string, findings []export.Finding, least string) ([]Item, map[string]bool, error) {
	if least = strings.ToLower(strings.TrimSpace(least)); least == "" {
		least = DefaultSeverity
	}
	floor := severityRank(least)
	if floor == len(severities) {
		return nil, nil, fmt.Errorf("severity %q: use %s", least, strings.Join(severities, ", "))
	}
	named := export.Identify(subjectType, subject, findings)
	all := make(map[string]bool, len(findings))
	var items []Item
	for i, f := range findings {
		n := named[i]
		if all[n.Fingerprint] {
			continue
		}
		all[n.Fingerprint] = true
		if severityRank(f.Severity) > floor {
			continue
		}
		items = append(items, Item{Fingerprint: n.Fingerprint, Severity: f.Severity, Title: f.Title, Asset: n.Asset,
			Via: f.Via, Rule: n.Rule, Vulnerability: f.Vulnerability, Kind: f.Kind, Detail: f.Detail, Fix: f.Fix,
			Count: f.Count})
	}
	sort.SliceStable(items, func(i, j int) bool { return severityRank(items[i].Severity) < severityRank(items[j].Severity) })
	return items, all, nil
}

// OfKinds keeps the items of the kinds named, in their order. A finding of
// another kind is still the subject's: its fingerprint stays among every
// finding's, so it is not taken for one that is gone.
func OfKinds(items []Item, kinds []string) []Item {
	var out []Item
	for _, it := range items {
		for _, k := range kinds {
			if strings.EqualFold(it.Kind, k) {
				out = append(out, it)
				break
			}
		}
	}
	return out
}

// Memory is what each destination was already told about each subject:
// the fingerprints of the findings it was sent, and when. It is a file in
// the data directory that only its owner can read.
type Memory struct {
	path string
	data memoryFile
}

type memoryFile struct {
	Version int `json:"version"`
	// Sent is, for each destination and subject, when each fingerprint was
	// sent.
	Sent map[string]map[string]string `json:"sent"`
}

// Open reads the memory at path; a file that is not there is an empty
// memory. A file that does not read is an error: taking it for empty
// would send everything again.
func Open(path string) (*Memory, error) {
	m := &Memory{path: path, data: memoryFile{Version: 1, Sent: map[string]map[string]string{}}}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &m.data); err != nil {
		return nil, fmt.Errorf("%s does not read as what was sent before (%w): move it aside to start again, and "+
			"expect what it held to be sent once more", path, err)
	}
	if m.data.Sent == nil {
		m.data.Sent = map[string]map[string]string{}
	}
	return m, nil
}

// Key names what a destination was told about a subject.
func Key(destination, subjectType, subject string) string {
	return strings.ToLower(destination) + "|" + subjectType + "|" + strings.ToLower(subject)
}

// Unsent returns the items a destination was not told of.
func (m *Memory) Unsent(key string, items []Item) []Item {
	var out []Item
	for _, it := range items {
		if _, sent := m.data.Sent[key][it.Fingerprint]; !sent {
			out = append(out, it)
		}
	}
	return out
}

// Gone returns the fingerprints a destination was told of that are no
// longer among the subject's findings, in order.
func (m *Memory) Gone(key string, current map[string]bool) []string {
	var out []string
	for fp := range m.data.Sent[key] {
		if !current[fp] {
			out = append(out, fp)
		}
	}
	sort.Strings(out)
	return out
}

// Value is what is kept under an identifier for a destination and
// subject: when a fingerprint was sent, or what a ticket last said; ""
// when nothing is.
func (m *Memory) Value(key, id string) string { return m.data.Sent[key][id] }

// Set keeps a value under an identifier for a destination and subject.
func (m *Memory) Set(key, id, value string) {
	if m.data.Sent[key] == nil {
		m.data.Sent[key] = map[string]string{}
	}
	m.data.Sent[key][id] = value
}

// Mark records that a destination was told of the items at a time.
func (m *Memory) Mark(key string, items []Item, at time.Time) {
	for _, it := range items {
		m.Set(key, it.Fingerprint, at.UTC().Format(time.RFC3339))
	}
}

// Forget drops fingerprints from what a destination was told, so that a
// finding that comes back is said again.
func (m *Memory) Forget(key string, prints []string) {
	for _, fp := range prints {
		delete(m.data.Sent[key], fp)
	}
	if len(m.data.Sent[key]) == 0 {
		delete(m.data.Sent, key)
	}
}

// Save writes the memory: to a file beside it first, then in its place,
// so that a write cut short leaves the old one whole.
func (m *Memory) Save() error {
	raw, err := json.MarshalIndent(m.data, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.path), 0o700); err != nil {
		return err
	}
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.path)
}

// Chunks cuts items into runs of at most size, the size of one message.
func Chunks(items []Item, size int) [][]Item {
	var out [][]Item
	for len(items) > size {
		out, items = append(out, items[:size]), items[size:]
	}
	if len(items) > 0 {
		out = append(out, items)
	}
	return out
}

// ProposalSubject is the subject of the alerts that tell of proposals
// newly awaiting a person's decision, in place of a subject's findings.
const ProposalSubject = "proposals awaiting review"

// Heading is the first line of a message about a subject's new findings,
// or about new proposals awaiting review.
func Heading(subject string, n int) string {
	if subject == ProposalSubject {
		if n == 1 {
			return "OWASP Amass: 1 new proposal awaiting review"
		}
		return fmt.Sprintf("OWASP Amass: %d new proposals awaiting review", n)
	}
	if n == 1 {
		return "OWASP Amass: 1 new finding for " + subject
	}
	return fmt.Sprintf("OWASP Amass: %d new findings for %s", n, subject)
}
