// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

// ProbePrinterPortsOption lets the probes that send data reach the raw
// printing ports (TCP 9100 to 9107), where a printer may print whatever
// arrives. Probes that only listen reach them either way.
const ProbePrinterPortsOption = "probe_printer_ports"

// ProbePrinterPorts reports whether options.probe_printer_ports is set to
// true. It is off by default.
func (c *Config) ProbePrinterPorts() bool {
	if c == nil || c.Options == nil {
		return false
	}
	on, _ := c.Options[ProbePrinterPortsOption].(bool)
	return on
}
