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

// Changes are written as JSON Lines or CSV, a cell a spreadsheet would run
// written as text, and the CSV columns are the record's fields in order.
func TestWriteChanges(t *testing.T) {
	changes := []Change{
		{Schema: ChangeSchema, Time: "2026-12-12T06:00:00Z", Subject: "acme.example", SubjectType: "FQDN",
			Since: "2026-12-05T06:00:00Z", Change: ChangeNew, Object: ObjectAsset, Type: "FQDN",
			Asset: "vpn.acme.example", AssetID: "7", FirstStored: "2026-12-10T01:00:00Z"},
		{Schema: ChangeSchema, Time: "2026-12-12T06:00:00Z", Subject: "acme.example", SubjectType: "FQDN",
			Since: "2026-12-05T06:00:00Z", Change: ChangeAnswer, Object: ObjectPage,
			Asset: "https://www.acme.example/", Detail: "=status 200 -> 301"},
	}

	var out bytes.Buffer
	if err := WriteChanges(&out, FormatJSONL, changes); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	var back Change
	if len(lines) != 2 || json.Unmarshal([]byte(lines[0]), &back) != nil || !reflect.DeepEqual(back, changes[0]) ||
		strings.Contains(lines[0], "relation") {
		t.Errorf("jsonl = %s", out.String())
	}

	out.Reset()
	if err := WriteChanges(&out, FormatCSV, changes); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&out).ReadAll()
	if err != nil || len(rows) != 3 || !reflect.DeepEqual(rows[0], changeColumns) || rows[1][8] != "vpn.acme.example" ||
		rows[2][len(rows[2])-1] != "'=status 200 -> 301" {
		t.Errorf("csv = %v, %v", rows, err)
	}

	typ := reflect.TypeOf(Change{})
	var fields []string
	for i := 0; i < typ.NumField(); i++ {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		fields = append(fields, name)
	}
	if !reflect.DeepEqual(fields, changeColumns) || len(Change{}.row()) != len(changeColumns) {
		t.Errorf("columns %v\nfields  %v", changeColumns, fields)
	}
}
