// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

// ExposureChecksOption turns on the exposure checks: GETs of the well-known
// paths that expose source control, environment files and server internals
// (semantics exposure_checks.json), and the NTLM logins, never finished,
// that read the names a server gives for itself (ntlm_probes). They also
// need active mode.
const ExposureChecksOption = "exposure_checks"

// ExposureChecks reports whether options.exposure_checks is set to true.
// The checks are off by default.
func (c *Config) ExposureChecks() bool {
	if c == nil || c.Options == nil {
		return false
	}
	on, _ := c.Options[ExposureChecksOption].(bool)
	return on
}
