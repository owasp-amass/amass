// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"slices"
	"testing"

	"github.com/owasp-amass/amass/v5/config"
)

// A printer port in scope.ports is sent nothing unless the option says so,
// and only the printer ports are held back.
func TestPrinterPortsAreSentNothing(t *testing.T) {
	cfg := config.NewConfig()
	cfg.Scope.Ports = []int{8080, 9099, 9100, 9103, 9107, 9108}

	if got := HTTPPorts(cfg); !slices.Equal(got, []int{8080, 9099, 9108}) {
		t.Errorf("HTTPPorts = %v, want the printer ports left out", got)
	}
	for _, p := range []int{9100, 9104, 9107} {
		if SendablePort(cfg, p) {
			t.Errorf("printer port %d is sendable", p)
		}
	}
	if !SendablePort(nil, 443) || SendablePort(nil, 9100) {
		t.Error("a nil config should hold back the printer ports only")
	}

	cfg.Options[config.ProbePrinterPortsOption] = true
	if got := HTTPPorts(cfg); !slices.Equal(got, cfg.Scope.Ports) {
		t.Errorf("HTTPPorts = %v with probe_printer_ports", got)
	}
}
