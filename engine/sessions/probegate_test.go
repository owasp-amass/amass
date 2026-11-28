// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"testing"

	"github.com/owasp-amass/amass/v5/config"
	amassnet "github.com/owasp-amass/amass/v5/internal/net"
)

func TestProbeLimitsFromConfigAndEnv(t *testing.T) {
	cfg := config.NewConfig()
	cfg.Options = map[string]interface{}{"probe_per_address": 8, "probe_per_name": -1}
	l := ProbeLimitsFromConfig(cfg, amassnet.DefaultProbeLimits)
	if l != (amassnet.ProbeLimits{PerDomain: 16, PerName: 4, PerAddress: 8}) {
		t.Errorf("from the configuration: %+v", l)
	}

	env := map[string]string{ProbePerAddressEnv: "0", ProbePerNameEnv: "three"}
	l = ProbeLimitsFromEnv(l, func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	if l != (amassnet.ProbeLimits{PerDomain: 16, PerName: 4, PerAddress: 0}) {
		t.Errorf("from the environment: %+v", l)
	}
}

// An enumeration's options only lower the engine's limits.
func TestSessionProbeGateOnlyLowers(t *testing.T) {
	engine := amassnet.ProbeLimits{PerDomain: 16, PerName: 2, PerAddress: 0}
	cfg := config.NewConfig()
	if sessionProbeGate(cfg, engine) != nil {
		t.Error("a configuration without probe limits got a gate of its own")
	}

	cfg.Options = map[string]interface{}{"probe_per_domain": 32, "probe_per_name": 1, "probe_per_address": 3}
	g := sessionProbeGate(cfg, engine)
	if g == nil || g.Limits() != (amassnet.ProbeLimits{PerName: 1, PerAddress: 3}) {
		t.Errorf("the enumeration's own limits = %+v", g.Limits())
	}

	cfg.Options = map[string]interface{}{"probe_per_domain": 32}
	if sessionProbeGate(cfg, engine) != nil {
		t.Error("a limit above the engine's made a gate")
	}
}
