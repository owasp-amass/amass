// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"maps"
	"testing"
)

func TestEvidenceAging(t *testing.T) {
	if apply, scale, days := NewConfig().EvidenceAging(); !apply || scale != 1 || days != nil {
		t.Errorf("unset: apply %v, scale %v, days %v", apply, scale, days)
	}
	var none *Config
	if apply, scale, days := none.EvidenceAging(); !apply || scale != 1 || days != nil {
		t.Errorf("no configuration: apply %v, scale %v, days %v", apply, scale, days)
	}

	for _, tc := range []struct {
		set   map[string]interface{}
		apply bool
		scale float64
		days  map[string]int
	}{
		{map[string]interface{}{}, true, 1, nil},
		{map[string]interface{}{"apply": false}, false, 1, nil},
		{map[string]interface{}{"scale": 2}, true, 2, nil},
		{map[string]interface{}{"scale": 0.5, "apply": true}, true, 0.5, nil},
		{map[string]interface{}{"days": map[string]interface{}{"shared-mx": 30, "reverse-dns-own-network": 0}},
			true, 1, map[string]int{"shared-mx": 30, "reverse-dns-own-network": 0}},
	} {
		c := NewConfig()
		c.Options = map[string]interface{}{EvidenceAgeOption: tc.set}
		if err := c.loadEvidenceAgeSettings(c); err != nil {
			t.Fatalf("%v: %v", tc.set, err)
		}
		if apply, scale, days := c.EvidenceAging(); apply != tc.apply || scale != tc.scale || !maps.Equal(days, tc.days) {
			t.Errorf("%v: apply %v, scale %v, days %v", tc.set, apply, scale, days)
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
		if apply, scale, days := sent.EvidenceAging(); apply != tc.apply || scale != tc.scale ||
			!maps.Equal(days, tc.days) {
			t.Errorf("%v over JSON: apply %v, scale %v, days %v", tc.set, apply, scale, days)
		}
	}

	for _, bad := range []interface{}{
		"on",
		map[string]interface{}{"apply": "yes"},
		map[string]interface{}{"scale": 0},
		map[string]interface{}{"scale": -1},
		map[string]interface{}{"scale": MaxEvidenceAgeScale + 1},
		map[string]interface{}{"scale": "2"},
		map[string]interface{}{"days": 30},
		map[string]interface{}{"days": map[string]interface{}{"no-such-signal": 30}},
		map[string]interface{}{"days": map[string]interface{}{"shared-mx": -1}},
		map[string]interface{}{"days": map[string]interface{}{"shared-mx": MaxEvidenceAgeDays + 1}},
		map[string]interface{}{"days": map[string]interface{}{"shared-mx": 1.5}},
		map[string]interface{}{"window": 3},
	} {
		c := NewConfig()
		c.Options = map[string]interface{}{EvidenceAgeOption: bad}
		if err := c.loadEvidenceAgeSettings(c); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
}
