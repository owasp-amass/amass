// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

// ProbeIntensityOption says which hellos the port identification sends to
// a silent port: those the port is known for, and every other hello whose
// rarity (1 to 9) is at most the intensity. 0 sends no hello at all.
const ProbeIntensityOption = "probe_intensity"

// DefaultProbeIntensity sends a port the hellos it is known for and the
// generic hello, the one that draws an answer from most servers.
const DefaultProbeIntensity = 2

// ProbeIntensity returns options.probe_intensity, from 0 to 9: a number
// below 0 is 0 and one above 9 is 9, and a value that is not a number, or
// none, is DefaultProbeIntensity.
func (c *Config) ProbeIntensity() int {
	if c == nil || c.Options == nil {
		return DefaultProbeIntensity
	}

	var n int
	switch v := c.Options[ProbeIntensityOption].(type) {
	case int:
		n = v
	case float64:
		n = int(v)
	default:
		return DefaultProbeIntensity
	}
	return min(max(n, 0), 9)
}
