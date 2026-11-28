// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"time"
)

// defaultProbeTimeoutMS is the connect timeout, in milliseconds, of active
// enumeration probes when the configuration does not set one.
const defaultProbeTimeoutMS = 2000

// ProbeTimeout returns the longest an active-enumeration probe waits to
// connect to a host's port, HTTP probes included. A filtered or dead port
// waits out this whole duration, holding its place at the engine's probe
// gate, so this is the dominant lever on how long an active enumeration
// takes against unresponsive hosts. The option "probe_timeout_ms" overrides
// the 2000ms (2s) default; zero or less yields the default, since a zero
// timeout would fail every probe.
func (c *Config) ProbeTimeout() time.Duration {
	ms := defaultProbeTimeoutMS
	if c != nil && c.Options != nil {
		switch v := c.Options["probe_timeout_ms"].(type) {
		case int:
			if v > 0 {
				ms = v
			}
		case int64:
			if v > 0 {
				ms = int(v)
			}
		case float64:
			if v > 0 {
				ms = int(v)
			}
		}
	}

	return time.Duration(ms) * time.Millisecond
}

func (c *Config) loadActiveSettings(cfg *Config) error {
	// Retrieve the active option from the configuration
	activeinterface, ok := c.Options["active"]
	if !ok {
		// "active" not found in options, so nothing to do here
		return nil
	}

	active, ok := activeinterface.(bool)
	if !ok {
		return fmt.Errorf("failed to parse active setting, value is not a boolean")
	}

	c.Active = active
	return nil
}
