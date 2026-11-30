// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import "testing"

func TestExposureChecks(t *testing.T) {
	var nilConfig *Config
	if nilConfig.ExposureChecks() || NewConfig().ExposureChecks() {
		t.Error("the exposure checks are on by default")
	}
	c := NewConfig()
	c.Options = map[string]interface{}{ExposureChecksOption: "true"}
	if c.ExposureChecks() {
		t.Error("a string turned the exposure checks on")
	}
	c.Options[ExposureChecksOption] = true
	if !c.ExposureChecks() {
		t.Error("options.exposure_checks: true did not turn the checks on")
	}
}
