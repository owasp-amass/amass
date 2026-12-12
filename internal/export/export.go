// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package export writes what Amass found as records other systems read: a
// SIEM, an inventory, a ticket queue. A record is flat, one line of JSON or
// one row of CSV, and its fields keep their names and meanings from one
// release to the next (FindingSchema names the version).
package export

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// FindingSchema is the version of the finding record. It changes when a
// field is renamed, removed or changes its meaning; a new field does not
// change it.
const FindingSchema = "amass.finding/1"

// Severities of a finding, as the attack rules rate how likely an attacker
// is to use it; info is a finding no rule reads.
const (
	SeverityHigh   = "high"
	SeverityMedium = "medium"
	SeverityLow    = "low"
	SeverityInfo   = "info"
)

// Finding is one thing a lens found about one asset of a subject.
type Finding struct {
	Schema string `json:"schema"`
	// Time is when the record was made (RFC 3339, UTC): the database is
	// read then, and holds what the enumerations stored before.
	Time string `json:"time"`
	// Subject is the domain or organization asked about.
	Subject     string `json:"subject"`
	SubjectType string `json:"subject_type"`
	// Lens and Kind say what was found, in the names the lenses use
	// (exposure / remote_access); Title says it in words.
	Lens     string `json:"lens"`
	Kind     string `json:"kind"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	// Asset is what the finding is about, AssetID its ID in the Asset
	// Database when it is stored there, and Via what it is reached
	// through (a product's service, a service's host).
	Asset     string `json:"asset,omitempty"`
	AssetType string `json:"asset_type,omitempty"`
	AssetID   string `json:"asset_id,omitempty"`
	Via       string `json:"via,omitempty"`
	// Count is how many the record stands for when it names no asset, or
	// more than the one it names.
	Count  int    `json:"count,omitempty"`
	Detail string `json:"detail,omitempty"`
	// A vulnerability the finding rests on.
	Vulnerability  string  `json:"vulnerability,omitempty"`
	CVSS           float64 `json:"cvss,omitempty"`
	KnownExploited bool    `json:"known_exploited,omitempty"`
	Software       string  `json:"software,omitempty"`
	// The attack step that uses the finding: its ATT&CK tactic and
	// techniques, and what breaks it.
	AttackStep string   `json:"attack_step,omitempty"`
	Tactic     string   `json:"tactic,omitempty"`
	Techniques []string `json:"techniques,omitempty"`
	Fix        string   `json:"fix,omitempty"`
}

// Formats are the formats records are written in.
const (
	FormatJSONL = "jsonl"
	FormatCSV   = "csv"
)

// findingColumns are the CSV columns, in order. A new field is added at
// the end, so a reader of the earlier columns still reads them.
var findingColumns = []string{"schema", "time", "subject", "subject_type", "lens", "kind", "title", "severity",
	"asset", "asset_type", "asset_id", "via", "count", "detail", "vulnerability", "cvss", "known_exploited",
	"software", "attack_step", "tactic", "techniques", "fix"}

// WriteFindings writes the findings in the format: one JSON object a line
// (jsonl), or CSV with a header row.
func WriteFindings(w io.Writer, format string, findings []Finding) error {
	switch format {
	case FormatJSONL:
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		for _, f := range findings {
			if err := enc.Encode(f); err != nil {
				return err
			}
		}
		return nil
	case FormatCSV:
		cw := csv.NewWriter(w)
		if err := cw.Write(findingColumns); err != nil {
			return err
		}
		for _, f := range findings {
			if err := cw.Write(f.row()); err != nil {
				return err
			}
		}
		cw.Flush()
		return cw.Error()
	}
	return fmt.Errorf("export format %q: use %s or %s", format, FormatJSONL, FormatCSV)
}

func (f Finding) row() []string {
	count, cvss, kev := "", "", ""
	if f.Count != 0 {
		count = strconv.Itoa(f.Count)
	}
	if f.CVSS != 0 {
		cvss = strconv.FormatFloat(f.CVSS, 'f', -1, 64)
	}
	if f.KnownExploited {
		kev = "true"
	}
	row := []string{f.Schema, f.Time, f.Subject, f.SubjectType, f.Lens, f.Kind, f.Title, f.Severity, f.Asset,
		f.AssetType, f.AssetID, f.Via, count, f.Detail, f.Vulnerability, cvss, kev, f.Software, f.AttackStep,
		f.Tactic, strings.Join(f.Techniques, " "), f.Fix}
	for i, cell := range row {
		row[i] = safeCell(cell)
	}
	return row
}

// safeCell keeps a spreadsheet from running a cell as a formula: text a
// lens read from the Internet (a banner, a page title) can start with =,
// +, - or @, which a spreadsheet takes for one.
func safeCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

// KindTitle says a finding's kind in words: remote_access is "Remote
// access".
func KindTitle(kind string) string {
	words := strings.Fields(strings.NewReplacer("_", " ", "-", " ").Replace(kind))
	if len(words) == 0 {
		return ""
	}
	words[0] = strings.ToUpper(words[0][:1]) + words[0][1:]
	return strings.Join(words, " ")
}
