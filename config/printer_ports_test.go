// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import "testing"

// The printer ports are left alone unless the option is true.
func TestProbePrinterPorts(t *testing.T) {
	var none *Config
	if none.ProbePrinterPorts() || NewConfig().ProbePrinterPorts() {
		t.Error("the printer ports are probed by default")
	}
	c := NewConfig()
	c.Options = map[string]any{ProbePrinterPortsOption: "yes"}
	if c.ProbePrinterPorts() {
		t.Error("a value that is not a boolean turned it on")
	}
	c.Options[ProbePrinterPortsOption] = true
	if !c.ProbePrinterPorts() {
		t.Error("true did not turn it on")
	}
}
