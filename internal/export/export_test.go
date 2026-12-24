// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package export

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func sample() []Finding {
	return []Finding{
		{Schema: FindingSchema, Time: "2026-12-12T06:00:00Z", Subject: "acme.example", SubjectType: "FQDN",
			Lens: "vulnerable", Kind: "known_exploited", Title: "Known exploited", Severity: SeverityHigh,
			Asset: "Example Server 1.0", AssetType: "Product", Via: "vpn.acme.example", Vulnerability: "CVE-2026-0001",
			CVSS: 9.8, KnownExploited: true, Software: "Example Server 1.0", AttackStep: "Exploit the service",
			Tactic: "Initial Access", Techniques: []string{"T1190", "T1210"}, Fix: "Update it"},
		{Schema: FindingSchema, Time: "2026-12-12T06:00:00Z", Subject: "acme.example", SubjectType: "FQDN",
			Lens: "web", Kind: "page_title", Title: "Page title", Severity: SeverityInfo, Asset: "www.acme.example",
			AssetType: "FQDN", AssetID: "42", Detail: `=HYPERLINK("http://evil.example","x"), with a "quote"` + "\nand a line"},
		{Schema: FindingSchema, Time: "2026-12-12T06:00:00Z", Subject: "acme.example", SubjectType: "FQDN",
			Lens: "contacts", Kind: "people", Title: "People", Severity: SeverityLow, Count: 3},
	}
}

// A line of JSON is one finding, and reads back as it was written; an empty
// field is left out.
func TestWriteFindingsJSONL(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFindings(&buf, FormatJSONL, sample()); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("%d lines: %s", len(lines), buf.String())
	}
	for i, line := range lines {
		var got Finding
		if err := json.Unmarshal([]byte(line), &got); err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		if !reflect.DeepEqual(got, sample()[i]) {
			t.Errorf("line %d = %+v", i, got)
		}
	}
	if strings.Contains(lines[2], "asset") || strings.Contains(lines[2], "cvss") || !strings.Contains(lines[2], `"count":3`) {
		t.Errorf("a finding with no asset: %s", lines[2])
	}
	if !strings.Contains(lines[1], `=HYPERLINK(\"http://evil.example\",\"x\")`) {
		t.Errorf("JSON keeps the text as it is: %s", lines[1])
	}
}

// CSV has a header and a row for each finding with every column; text that
// a spreadsheet would run as a formula is written as text.
func TestWriteFindingsCSV(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFindings(&buf, FormatCSV, sample()); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 || !reflect.DeepEqual(rows[0], findingColumns) {
		t.Fatalf("rows = %v", rows)
	}
	col := func(name string) int {
		for i, c := range findingColumns {
			if c == name {
				return i
			}
		}
		t.Fatalf("no column %s", name)
		return -1
	}
	for i, row := range rows {
		if len(row) != len(findingColumns) {
			t.Errorf("row %d has %d cells", i, len(row))
		}
	}
	if rows[1][col("techniques")] != "T1190 T1210" || rows[1][col("cvss")] != "9.8" ||
		rows[1][col("known_exploited")] != "true" {
		t.Errorf("row 1 = %v", rows[1])
	}
	if got := rows[2][col("detail")]; !strings.HasPrefix(got, "'=HYPERLINK") || !strings.Contains(got, "\nand a line") {
		t.Errorf("a formula was left to run: %q", got)
	}
	if rows[3][col("count")] != "3" || rows[3][col("cvss")] != "" || rows[3][col("known_exploited")] != "" {
		t.Errorf("row 3 = %v", rows[3])
	}
}

// The columns are the record's fields, in the record's order: a field
// added to one and not the other fails here.
func TestColumnsMatchTheRecord(t *testing.T) {
	typ := reflect.TypeOf(Finding{})
	var fields []string
	for i := 0; i < typ.NumField(); i++ {
		// a field that is no part of the record has no name in it
		if name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ","); name != "-" {
			fields = append(fields, name)
		}
	}
	if !reflect.DeepEqual(fields, findingColumns) {
		t.Errorf("columns %v\nfields  %v", findingColumns, fields)
	}
	if len(Finding{}.row()) != len(findingColumns) {
		t.Error("a row has another number of cells than the header")
	}
}

func TestFormatsAndTitles(t *testing.T) {
	if err := WriteFindings(&bytes.Buffer{}, "xml", nil); err == nil || !strings.Contains(err.Error(), "jsonl or csv") {
		t.Errorf("an unknown format: %v", err)
	}
	for kind, want := range map[string]string{"remote_access": "Remote access", "cve": "CVE", "ci-cd": "CI CD",
		"internal_details_in_dns": "Internal details in DNS", "url_credentials": "URL credentials", "": ""} {
		if got := KindTitle(kind); got != want {
			t.Errorf("KindTitle(%q) = %q, want %q", kind, got, want)
		}
	}
	for in, want := range map[string]string{"=1+1": "'=1+1", "-x": "'-x", "@a": "'@a", "+1": "'+1", "plain": "plain", "": ""} {
		if got := safeCell(in); got != want {
			t.Errorf("safeCell(%q) = %q", in, got)
		}
	}
}
