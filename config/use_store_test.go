// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0
package config

import (
	"path/filepath"
	"testing"
)

// A run with another configuration file still writes where the first does.
func TestUseStoreOf(t *testing.T) {
	load := func(content string) *Config {
		t.Helper()
		c := NewConfig()
		if err := c.LoadDraft(filepath.Join(t.TempDir(), "x.yaml"), []byte(content)); err != nil {
			t.Fatal(err)
		}
		return c
	}
	main := load("options:\n  database: postgres://acme:pw@db.example:5432/assetdb\n  engine: http://engine.example:4000\n" +
		"  ai:\n    attribution: auto\n    journal: /data/review.jsonl\n")

	other := load("options:\n  database: postgres://other:pw@other.example:5432/x\n  probe_pace_ms: 900\n  ai:\n" +
		"    attribution: journal\n    journal: /tmp/mine.jsonl\n")
	other.UseStoreOf(main)
	if len(other.GraphDBs) != 1 || other.GraphDBs[0].Host != "db.example" ||
		other.Options["database"] != main.Options["database"] || other.Options["engine"] != main.Options["engine"] {
		t.Errorf("the store is %+v, %v", other.GraphDBs, other.Options)
	}
	if other.AI.Attribution != "journal" || other.AI.Journal != "/data/review.jsonl" ||
		other.Options["ai"].(map[string]interface{})["journal"] != "/data/review.jsonl" {
		t.Errorf("the AI settings are %+v, %v", other.AI, other.Options["ai"])
	}
	if other.Options["probe_pace_ms"] != 900 {
		t.Errorf("its own settings are lost: %v", other.Options)
	}

	bare := load("active: true\n")
	bare.UseStoreOf(main)
	if bare.AI != main.AI || bare.Options["ai"] == nil || !bare.Active {
		t.Errorf("a file that says nothing of AI has %+v", bare.AI)
	}
}
