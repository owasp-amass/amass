// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package export

import (
	"bytes"
	"encoding/csv"
	"reflect"
	"strings"
	"testing"
)

// Assets and differences are written as JSON Lines or CSV, and the CSV
// columns of each are the record's fields in order.
func TestWriteAssetsAndDifferences(t *testing.T) {
	assets := []Asset{{Schema: AssetSchema, Time: "2026-12-12T06:00:00Z", Subject: "acme.example", SubjectType: "FQDN",
		Kind: "name", Asset: "www.acme.example", AssetType: "FQDN", AssetID: "7",
		Addresses: []string{"198.51.100.7", "198.51.100.8"}, Owner: "Acme Example"}}
	differences := []Difference{{Schema: DifferenceSchema, Time: "2026-12-12T06:00:00Z", Subject: "acme.example",
		SubjectType: "FQDN", Difference: DifferenceDisagree, Reason: ReasonOwner, Kind: "name",
		Asset: "www.acme.example", Row: 3, Inventory: "Other", Amass: "Acme Example", Approximate: true}}

	var out bytes.Buffer
	if err := WriteAssets(&out, FormatCSV, assets); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&out).ReadAll()
	if err != nil || len(rows) != 2 || !reflect.DeepEqual(rows[0], AssetColumns()) ||
		rows[1][8] != "198.51.100.7 198.51.100.8" || rows[1][4] != "name" {
		t.Errorf("assets csv = %v, %v", rows, err)
	}
	out.Reset()
	if err := WriteDifferences(&out, FormatCSV, differences); err != nil {
		t.Fatal(err)
	}
	rows, err = csv.NewReader(&out).ReadAll()
	if err != nil || len(rows) != 2 || !reflect.DeepEqual(rows[0], DifferenceColumns()) || rows[1][10] != "3" ||
		rows[1][14] != "true" {
		t.Errorf("differences csv = %v, %v", rows, err)
	}
	out.Reset()
	if err := WriteDifferences(&out, FormatJSONL, differences); err != nil ||
		!strings.Contains(out.String(), `"difference":"disagreement","reason":"owner_differs"`) {
		t.Errorf("differences jsonl = %s, %v", out.String(), err)
	}

	for _, rec := range []Record{Asset{}, Difference{}} {
		typ := reflect.TypeOf(rec)
		var fields []string
		for i := 0; i < typ.NumField(); i++ {
			name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
			fields = append(fields, name)
		}
		if !reflect.DeepEqual(fields, rec.columns()) || len(rec.row()) != len(rec.columns()) {
			t.Errorf("%s: columns %v\nfields  %v", rec.name(), rec.columns(), fields)
		}
	}
}

// Each kind of record but findings has its own place at a destination,
// named by a setting of its own, and Sentinel needs a stream.
func TestSettingsByKind(t *testing.T) {
	required, optional := Settings(Sentinel)
	if strings.Join(required, ",") != "endpoint,rule,tenant,client_id,stream" ||
		!strings.Contains(strings.Join(optional, ","), "changes_stream,differences_stream,assets_stream") {
		t.Errorf("sentinel: %v, %v", required, optional)
	}
	if _, optional := Settings(Splunk); !strings.Contains(strings.Join(optional, ","), "differences_sourcetype") {
		t.Errorf("splunk: %v", optional)
	}
	if required, optional := Settings("syslog"); required != nil || optional != nil {
		t.Error("a destination that is not one has settings")
	}
}
