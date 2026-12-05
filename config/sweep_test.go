// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"slices"
	"testing"
	"time"
)

func TestSweepSettings(t *testing.T) {
	var nilConfig *Config
	for _, c := range []*Config{nilConfig, NewConfig()} {
		if got := c.SweepProbes(); got != SweepProbesLikely {
			t.Errorf("the default is %q, want %q", got, SweepProbesLikely)
		}
		if got := c.SweepFirstPorts(); !slices.Equal(got, DefaultSweepFirstPorts) {
			t.Errorf("the default first ports are %v", got)
		}
	}

	// The values as YAML gives them, and as JSON does on the way to the
	// engine; a port listed twice counts once.
	c := NewConfig()
	c.Options = map[string]interface{}{
		SweepProbesOption:     " Named ",
		SweepFirstPortsOption: []interface{}{8443, float64(22), "443", 8443},
	}
	if err := c.loadSweepSettings(c); err != nil {
		t.Fatal(err)
	}
	if got := c.SweepProbes(); got != SweepProbesNamed {
		t.Errorf("sweep_probes = %q, want %q", got, SweepProbesNamed)
	}
	if got := c.SweepFirstPorts(); !slices.Equal(got, []int{8443, 22, 443}) {
		t.Errorf("sweep_first_ports = %v", got)
	}

	// The list returned is the caller's own.
	c.SweepFirstPorts()[0] = 1
	if got := c.SweepFirstPorts(); got[0] != 8443 {
		t.Error("a caller changed the configuration's first ports")
	}

	// One option set leaves the other at its default.
	c = NewConfig()
	c.Options = map[string]interface{}{SweepProbesOption: SweepProbesAll}
	if err := c.loadSweepSettings(c); err != nil {
		t.Fatal(err)
	}
	if c.SweepProbes() != SweepProbesAll || !slices.Equal(c.SweepFirstPorts(), DefaultSweepFirstPorts) {
		t.Errorf("sweep_probes = %q with first ports %v", c.SweepProbes(), c.SweepFirstPorts())
	}
}

// The pace of the first-port checks is one swept address a second unless
// it is set; zero, which turns the pacing off, is a setting.
func TestSweepFirstPace(t *testing.T) {
	var nilConfig *Config
	for _, c := range []*Config{nilConfig, NewConfig()} {
		if got := c.SweepFirstPace(); got != DefaultSweepFirstPaceMS*time.Millisecond {
			t.Errorf("the default pace is %v", got)
		}
	}

	for _, set := range []struct {
		raw  interface{}
		want time.Duration
	}{{250, 250 * time.Millisecond}, {float64(0), 0}, {"500", 500 * time.Millisecond}} {
		c := NewConfig()
		c.Options = map[string]interface{}{SweepFirstPaceOption: set.raw}
		if err := c.loadSweepSettings(c); err != nil {
			t.Fatalf("%v: %v", set.raw, err)
		}
		if got := c.SweepFirstPace(); got != set.want {
			t.Errorf("sweep_first_pace_ms %v = %v, want %v", set.raw, got, set.want)
		}
		if c.SweepProbes() != SweepProbesLikely {
			t.Errorf("setting the pace changed sweep_probes to %q", c.SweepProbes())
		}
	}
}

func TestSweepSettingsRefused(t *testing.T) {
	for name, options := range map[string]map[string]interface{}{
		"an unknown value":   {SweepProbesOption: "some"},
		"a value not a word": {SweepProbesOption: true},
		"an empty list":      {SweepFirstPortsOption: []interface{}{}},
		"not a list":         {SweepFirstPortsOption: 443},
		"port zero":          {SweepFirstPortsOption: []interface{}{0}},
		"a port too high":    {SweepFirstPortsOption: []interface{}{65536}},
		"a fraction":         {SweepFirstPortsOption: []interface{}{80.5}},
		"a word":             {SweepFirstPortsOption: []interface{}{"https"}},
		"a negative pace":    {SweepFirstPaceOption: -1},
		"a pace too long":    {SweepFirstPaceOption: maxSweepFirstPaceMS + 1},
		"a pace in words":    {SweepFirstPaceOption: "fast"},
		"a pace in parts":    {SweepFirstPaceOption: 0.5},
	} {
		c := NewConfig()
		c.Options = options
		if err := c.loadSweepSettings(c); err == nil {
			t.Errorf("%s was accepted", name)
		}
		if c.Sweep != nil {
			t.Errorf("%s left settings behind", name)
		}
	}
}
