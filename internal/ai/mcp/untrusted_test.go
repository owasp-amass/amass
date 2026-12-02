// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"encoding/json"
	"strings"
	"testing"
)

// A graph tool's result keeps its shape, and gives no more than the limit
// of any one text value, wherever the value is; a result within the limit
// is returned as it was.
func TestClipStrings(t *testing.T) {
	short := json.RawMessage(`{"id": "12",  "asset": {"name": "www.example.com", "port": 443}}`)
	if got := clipStrings(short, 20); string(got) != string(short) {
		t.Errorf("a result within the limit was rewritten: %s", got)
	}

	body := strings.Repeat("a", 30) + "é" + strings.Repeat("b", 30)
	raw, _ := json.Marshal(map[string]any{"id": "12", "count": 3,
		"asset": map[string]any{"output": body, "tags": []any{"ok", body}}})

	var got struct {
		ID    string `json:"id"`
		Count int    `json:"count"`
		Asset struct {
			Output string   `json:"output"`
			Tags   []string `json:"tags"`
		} `json:"asset"`
	}
	if err := json.Unmarshal(clipStrings(raw, 31), &got); err != nil {
		t.Fatal(err)
	}
	// the limit falls inside the two-byte character, which is left out whole
	want := strings.Repeat("a", 30) + "… [32 more bytes not shown]"
	if got.ID != "12" || got.Count != 3 || got.Asset.Output != want || len(got.Asset.Tags) != 2 ||
		got.Asset.Tags[0] != "ok" || got.Asset.Tags[1] != want {
		t.Errorf("clipped result = %+v, want the long values as %q", got, want)
	}

	if got := clipStrings(json.RawMessage("not json"), 5); string(got) != "not json" {
		t.Errorf("a result that is not JSON was rewritten: %s", got)
	}
}
