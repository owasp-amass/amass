// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// The filter reaches the engine, which gets the configuration as JSON.
func TestSourceFilterIsSentToTheEngine(t *testing.T) {
	c := NewConfig()
	c.SourceFilter = SourceFilter{Include: []string{"crt.sh"}, Exclude: []string{"Chaos"}}
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var got Config
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.SourceFilter.Include, c.SourceFilter.Include) ||
		!slices.Equal(got.SourceFilter.Exclude, c.SourceFilter.Exclude) {
		t.Errorf("the engine gets %+v", got.SourceFilter)
	}
	for plugin, want := range map[string]bool{"CRT.SH": true, "Chaos": false, "Anubis": false,
		// these work on what the sources find
		"DNS": true, "Known-FQDN": true, "http-probes": true} {
		if got.SourceFilter.Allows(plugin) != want {
			t.Errorf("Allows(%s) = %t", plugin, !want)
		}
	}

	if (SourceFilter{Include: []string{"crt.sh"}, Exclude: []string{"dns"}}).Allows("DNS") {
		t.Error("a plugin named by Exclude runs")
	}

	if data, err = json.Marshal(NewConfig()); err != nil || strings.Contains(string(data), "source_filter") {
		t.Errorf("a configuration without a filter says %s, %v", data, err)
	}
}
