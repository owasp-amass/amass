// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"testing"
)

func TestExpansionLimits(t *testing.T) {
	// unset imposes no limit
	if a, m := NewConfig().ExpansionLimits(); a != Unlimited || m != Unlimited {
		t.Errorf("unset: %d admissions, %d model decisions", a, m)
	}
	var none *Config
	if a, m := none.ExpansionLimits(); a != Unlimited || m != Unlimited {
		t.Errorf("no configuration: %d admissions, %d model decisions", a, m)
	}
	c := NewConfig()
	c.Options = map[string]interface{}{ExpansionOption: map[string]interface{}{"admissions": 5}}
	if err := c.loadExpansionSettings(c); err != nil {
		t.Fatal(err)
	}
	if a, m := c.ExpansionLimits(); a != 5 || m != Unlimited {
		t.Errorf("admissions alone: %d admissions, %d model decisions", a, m)
	}

	c = NewConfig()
	c.Options = map[string]interface{}{ExpansionOption: map[string]interface{}{"admissions": 5, "model_decisions": 0}}
	if err := c.loadExpansionSettings(c); err != nil {
		t.Fatal(err)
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
	if a, m := sent.ExpansionLimits(); a != 5 || m != 0 {
		t.Errorf("set: %d admissions, %d model decisions", a, m)
	}

	for _, bad := range []interface{}{
		"50",
		map[string]interface{}{"admissions": -1},
		map[string]interface{}{"admissions": MaxExpansionAdmissions + 1},
		map[string]interface{}{"model_decisions": "many"},
		map[string]interface{}{"depth": 2},
	} {
		c := NewConfig()
		c.Options = map[string]interface{}{ExpansionOption: bad}
		if err := c.loadExpansionSettings(c); err == nil {
			t.Errorf("%v: no error", bad)
		}
	}
}
