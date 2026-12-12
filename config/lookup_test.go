// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"testing"
)

// The owner-lookup mark goes to the engine with the configuration.
func TestOwnerLookupOption(t *testing.T) {
	c := NewConfig()
	if c.OwnerLookup() {
		t.Fatal("a new configuration is an owner lookup's")
	}
	c.SetOwnerLookup(true)
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var back Config
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if !back.OwnerLookup() {
		t.Error("the mark was lost on the way to the engine")
	}
	var none *Config
	if none.OwnerLookup() {
		t.Error("a nil configuration is an owner lookup's")
	}
}
