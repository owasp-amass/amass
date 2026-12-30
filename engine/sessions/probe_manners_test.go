// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"net/http"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v6/config"
	"github.com/owasp-amass/amass/v6/engine/registry"
)

// Rules the run cannot keep to stop it before it starts, and the headers go
// to the target's hosts alone.
func TestProbeHeadersOfASession(t *testing.T) {
	mgr := NewManager(quietLog(), registry.NewRegistry(quietLog())).(*manager)
	for option, value := range map[string]any{config.ProbeRateOption: 0,
		config.ProbeHeadersOption: map[string]any{"Host": "www.example.org"}} {
		cfg := sqliteConfig(t)
		cfg.SetOption(option, value)
		if s, err := mgr.NewSession(cfg); err == nil {
			mgr.CancelSession(s.ID())
			t.Errorf("a session started with %s: %v", option, value)
		} else if !strings.Contains(err.Error(), option) {
			t.Errorf("the error does not name %s: %v", option, err)
		}
	}

	cfg := sqliteConfig(t)
	cfg.SetOption(config.ProbeHeadersOption, map[string]any{"X-Bug-Bounty": "tester"})
	s, err := mgr.NewSession(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mgr.CancelSession(s.ID()) })
	for host, want := range map[string]bool{"WWW.example.com": true, "www.example.org": false, "198.51.100.4": false} {
		if got := s.(*Session).targets(host); got != want {
			t.Errorf("targets(%s) = %t, want %t", host, got, want)
		}
	}
	if s.Clients().Probe.Transport == http.DefaultTransport {
		t.Error("the probe client has no transport of its own")
	}
}
