// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	amassnet "github.com/owasp-amass/amass/v5/internal/net"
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
	// SweepFirstPaceOption is the time, in milliseconds, between the
	// first-port checks of two swept addresses.
	SweepFirstPaceOption = "sweep_first_pace_ms"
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

// DefaultSweepFirstPaceMS is options.sweep_first_pace_ms when it is not
// set: two swept addresses a second. First-port checks made as fast as the
// addresses arrive, several new addresses a second, lost connections to
// the hosts that are there. At one address a second, about the rate at
// which a run that probes every port of every swept address reaches a new
// one, none was lost; at two the services found by name were the same and
// a few at addresses with no name were not found, for checks that take
// two thirds of the time. 1000 is the setting that was seen to lose
// nothing.
const DefaultSweepFirstPaceMS = 500

// maxSweepFirstPaceMS bounds options.sweep_first_pace_ms: one minute.
const maxSweepFirstPaceMS = 60000

// SweepSettings is options.sweep_probes, options.sweep_first_ports and
// options.sweep_first_pace_ms. One that is not set is empty (nil for the
// pace, whose 0 means no pacing).
type SweepSettings struct {
	Probes      string `json:"probes,omitempty"`
	FirstPorts  []int  `json:"first_ports,omitempty"`
	FirstPaceMS *int   `json:"first_pace_ms,omitempty"`
}

// loadSweepSettings reads options.sweep_probes, one of all, likely and
// named, options.sweep_first_ports, a list of at least one port, and
// options.sweep_first_pace_ms, a whole number of milliseconds from 0 to
// maxSweepFirstPaceMS.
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

	if raw, ok := c.Options[SweepFirstPaceOption]; ok {
		ms, ok := wholeNumber(raw)
		if !ok || ms < 0 || ms > maxSweepFirstPaceMS {
			return fmt.Errorf("%s must be a whole number of milliseconds from 0 to %d", SweepFirstPaceOption,
				maxSweepFirstPaceMS)
		}
		set.FirstPaceMS = &ms
	}

	if set.Probes != "" || len(set.FirstPorts) > 0 || set.FirstPaceMS != nil {
		c.Sweep = &set
	}
	return nil
}

// portNumber reads one port of a list in the configuration: a whole number
// from 1 to 65535, as YAML or JSON gives it, or its digits.
func portNumber(v interface{}) (int, bool) {
	p, ok := wholeNumber(v)
	return p, ok && amassnet.CheckPort(p) == nil
}

// wholeNumber reads a whole number of the configuration, as YAML or JSON
// gives it, or its digits.
func wholeNumber(v interface{}) (int, bool) {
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
	return p, true
}

// SweepProbes returns options.sweep_probes, or SweepProbesLikely when it is
// not set.
func (c *Config) SweepProbes() string {
	if c == nil || c.Sweep == nil || c.Sweep.Probes == "" {
		return SweepProbesLikely
	}
	return c.Sweep.Probes
}

// SweepFirstPace returns options.sweep_first_pace_ms as a duration, or
// DefaultSweepFirstPaceMS when it is not set. Zero means the first-port
// checks are not paced.
func (c *Config) SweepFirstPace() time.Duration {
	if c == nil || c.Sweep == nil || c.Sweep.FirstPaceMS == nil {
		return DefaultSweepFirstPaceMS * time.Millisecond
	}
	return time.Duration(*c.Sweep.FirstPaceMS) * time.Millisecond
}

// SweepFirstPorts returns options.sweep_first_ports, or
// DefaultSweepFirstPorts when it is not set.
func (c *Config) SweepFirstPorts() []int {
	if c == nil || c.Sweep == nil || len(c.Sweep.FirstPorts) == 0 {
		return slices.Clone(DefaultSweepFirstPorts)
	}
	return slices.Clone(c.Sweep.FirstPorts)
}
