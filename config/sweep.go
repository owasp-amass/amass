// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// The options that say how an active run probes the addresses its
// neighborhood sweeps stored. A sweep stores the addresses around a located
// host to look up their reverse DNS names, and most of them are nothing:
// probing every port of each one is most of the probes a run sends in a
// netblock, nearly all unanswered.
const (
	// SweepProbesOption chooses which swept addresses are probed.
	SweepProbesOption = "sweep_probes"
	// SweepFirstPortsOption lists the ports SweepProbesLikely tries first.
	SweepFirstPortsOption = "sweep_first_ports"
)

// The values of options.sweep_probes. Each applies only to an address a
// sweep stored that has no DNS name: no forward name resolves to it and
// its reverse DNS lookup had no answer. Any other address is probed on
// every port.
const (
	// SweepProbesAll probes every port of every swept address.
	SweepProbesAll = "all"
	// SweepProbesLikely tries options.sweep_first_ports first and probes
	// the other ports only when one of those accepts or refuses the
	// connection. It is the default.
	SweepProbesLikely = "likely"
	// SweepProbesNamed sends such an address no probes.
	SweepProbesNamed = "named"
)

// DefaultSweepFirstPorts are options.sweep_first_ports when it is not set.
var DefaultSweepFirstPorts = []int{443, 80, 22}

// SweepSettings is options.sweep_probes and options.sweep_first_ports. One
// that is not set is empty.
type SweepSettings struct {
	Probes     string `json:"probes,omitempty"`
	FirstPorts []int  `json:"first_ports,omitempty"`
}

// loadSweepSettings reads options.sweep_probes, one of all, likely and
// named, and options.sweep_first_ports, a list of at least one port.
func (c *Config) loadSweepSettings(cfg *Config) error {
	var set SweepSettings

	if raw, ok := c.Options[SweepProbesOption]; ok {
		s, _ := raw.(string)
		switch s = strings.ToLower(strings.TrimSpace(s)); s {
		case SweepProbesAll, SweepProbesLikely, SweepProbesNamed:
			set.Probes = s
		default:
			return fmt.Errorf("%s must be %s, %s or %s", SweepProbesOption, SweepProbesAll, SweepProbesLikely,
				SweepProbesNamed)
		}
	}

	if raw, ok := c.Options[SweepFirstPortsOption]; ok {
		list, _ := raw.([]interface{})
		if len(list) == 0 {
			return fmt.Errorf("%s must be a list of ports, such as [443, 80, 22]", SweepFirstPortsOption)
		}
		for _, v := range list {
			p, ok := portNumber(v)
			if !ok {
				return fmt.Errorf("%s: %v is not a port from 1 to 65535", SweepFirstPortsOption, v)
			}
			if !slices.Contains(set.FirstPorts, p) {
				set.FirstPorts = append(set.FirstPorts, p)
			}
		}
	}

	if set.Probes != "" || len(set.FirstPorts) > 0 {
		c.Sweep = &set
	}
	return nil
}

// portNumber reads one port of a list in the configuration: a whole number
// from 1 to 65535, as YAML or JSON gives it, or its digits.
func portNumber(v interface{}) (int, bool) {
	var p int
	switch n := v.(type) {
	case int:
		p = n
	case int64:
		p = int(n)
	case float64:
		if n != float64(int(n)) {
			return 0, false
		}
		p = int(n)
	case string:
		var err error
		if p, err = strconv.Atoi(strings.TrimSpace(n)); err != nil {
			return 0, false
		}
	default:
		return 0, false
	}
	return p, p >= 1 && p <= 65535
}

// SweepProbes returns options.sweep_probes, or SweepProbesLikely when it is
// not set.
func (c *Config) SweepProbes() string {
	if c == nil || c.Sweep == nil || c.Sweep.Probes == "" {
		return SweepProbesLikely
	}
	return c.Sweep.Probes
}

// SweepFirstPorts returns options.sweep_first_ports, or
// DefaultSweepFirstPorts when it is not set.
func (c *Config) SweepFirstPorts() []int {
	if c == nil || c.Sweep == nil || len(c.Sweep.FirstPorts) == 0 {
		return slices.Clone(DefaultSweepFirstPorts)
	}
	return slices.Clone(c.Sweep.FirstPorts)
}
