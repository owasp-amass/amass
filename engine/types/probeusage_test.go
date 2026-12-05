// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestNetUsageProbes(t *testing.T) {
	u := &NetUsage{}
	src := "service_discovery/http_probes.(*httpProbing).query"
	u.Probed(src, ProbeAnswered, time.Second)
	u.Probed(src, ProbeTimedOut, 8*time.Second)
	u.Probed(src, ProbeRefused, time.Millisecond)
	u.Probed(src, 99, time.Millisecond) // an unknown outcome counts as failed
	// addresses whose probes were held back are counted apart from probes
	u.ProbesHeld(src)
	u.ProbesHeld(src)

	p := u.Probes()[src]
	if p.Outcomes != [probeOutcomes]int{1, 1, 0, 1, 1, 0} || p.Held != 2 {
		t.Errorf("outcomes = %v, held = %d", p.Outcomes, p.Held)
	}

	var b bytes.Buffer
	u.Log(slog.New(slog.NewTextHandler(&b, nil)), "shared network use")
	out := b.String()
	for _, want := range []string{"shared network use: probes", "answered=1", "timed_out=1", "refused=1",
		"failed=1", "probes=4", "addresses_held=2"} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q:\n%s", want, out)
		}
	}

	var none *NetUsage
	none.Probed(src, ProbeAnswered, 0)
	none.ProbesHeld(src)
	if len(none.Probes()) != 0 {
		t.Error("a nil NetUsage counted a probe")
	}
}
