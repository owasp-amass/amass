// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"testing"
)

func TestExamineLimits(t *testing.T) {
	if c, n := NewConfig().ExamineLimits(); c != DefaultExamineCandidates || n != DefaultExamineNames {
		t.Errorf("unset: %d candidates, %d names", c, n)
	}
	var none *Config
	if c, n := none.ExamineLimits(); c != DefaultExamineCandidates || n != DefaultExamineNames {
		t.Errorf("no configuration: %d candidates, %d names", c, n)
	}

	for _, tc := range []struct {
		set               map[string]interface{}
		candidates, names int
	}{
		{map[string]interface{}{"candidates": 5, "names": 20}, 5, 20},
		{map[string]interface{}{"candidates": 0}, 0, DefaultExamineNames},
		{map[string]interface{}{"names": 0}, DefaultExamineCandidates, 0},
		{map[string]interface{}{}, DefaultExamineCandidates, DefaultExamineNames},
	} {
		c := NewConfig()
		c.Options = map[string]interface{}{ExamineOption: tc.set}
		if err := c.loadExamineSettings(c); err != nil {
			t.Fatalf("%v: %v", tc.set, err)
		}
		if got, names := c.ExamineLimits(); got != tc.candidates || names != tc.names {
			t.Errorf("%v: %d candidates, %d names", tc.set, got, names)
		}

		// the engine receives the configuration as JSON
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		var sent Config
		if err := json.Unmarshal(raw, &sent); err != nil {
			t.Fatal(err)
		}
		if got, names := sent.ExamineLimits(); got != tc.candidates || names != tc.names {
			t.Errorf("%v over JSON: %d candidates, %d names", tc.set, got, names)
		}
	}

	for _, bad := range []interface{}{
		"25",
		map[string]interface{}{"candidates": -1},
		map[string]interface{}{"candidates": MaxExamineCandidates + 1},
		map[string]interface{}{"candidates": "many"},
		map[string]interface{}{"names": MaxExamineNames + 1},
		map[string]interface{}{"names": 1.5},
		map[string]interface{}{"hosts": 3},
	} {
		c := NewConfig()
		c.Options = map[string]interface{}{ExamineOption: bad}
		if err := c.loadExamineSettings(c); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
}
