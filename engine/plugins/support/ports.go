// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"slices"
	"sync"

	"github.com/owasp-amass/amass/v6/config"
)

// The configuration's scope.ports lists every port active enumeration may
// probe. Each probe speaks its own protocols: a probe that knows the
// protocol on a port claims it, so the HTTP probes leave it alone, and a
// probe tries only the ports it knows that scope.ports also lists.
var (
	claimMu sync.RWMutex
	claimed = map[int]string{}
)

// ClaimPorts records that a probe speaks the protocol usually on ports.
func ClaimPorts(probe string, ports ...int) {
	claimMu.Lock()
	defer claimMu.Unlock()
	for _, p := range ports {
		claimed[p] = probe
	}
}

// ClaimedPort reports whether a probe other than HTTP claims a port.
func ClaimedPort(port int) bool {
	claimMu.RLock()
	defer claimMu.RUnlock()
	_, ok := claimed[port]
	return ok
}

// ScopePorts returns the ports a probe knows that scope.ports lists or that a
// data source reported (ReportedPorts), in the probe's order.
func ScopePorts(cfg *config.Config, known []int, reported ...int) []int {
	if cfg == nil || cfg.Scope == nil {
		return nil
	}

	var out []int
	for _, p := range known {
		if slices.Contains(cfg.Scope.Ports, p) || slices.Contains(reported, p) {
			out = append(out, p)
		}
	}

	return out
}

// HTTPPorts returns the scope.ports, and the ports a data source reported,
// that no other probe claims, for the HTTP probes, leaving out the printer
// ports (SendablePort).
func HTTPPorts(cfg *config.Config, reported ...int) []int {
	if cfg == nil || cfg.Scope == nil {
		return nil
	}

	var out []int
	for _, p := range append(slices.Clone(cfg.Scope.Ports), reported...) {
		if !ClaimedPort(p) && SendablePort(cfg, p) && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}

	return out
}

// The raw printing ports: a printer listening on one may print whatever a
// probe sends it.
const (
	firstPrinterPort = 9100
	lastPrinterPort  = 9107
)

// SendablePort reports whether a probe that sends data, as an HTTP request,
// a TLS handshake or a protocol hello does, may send it to port: every port
// but the printer ports, unless options.probe_printer_ports is true. A
// probe that only listens for a greeting does not ask.
func SendablePort(cfg *config.Config, port int) bool {
	return port < firstPrinterPort || port > lastPrinterPort || cfg.ProbePrinterPorts()
}
