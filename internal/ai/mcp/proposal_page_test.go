// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/collect"
)

// list_proposals' page keeps what the enumerations of a target raised, or
// one run did, up to shortly after they ended, and names the run.
func TestProposalPage(t *testing.T) {
	at := func(hour, minute int) time.Time {
		return time.Date(2026, time.December, 1, hour, minute, 0, 0, time.UTC)
	}
	run := func(id, scope string, from, to time.Time) collect.Run {
		return collect.Run{ID: id, State: collect.StateFinished, StartedAt: from, EndedAt: to,
			Plan: collect.Plan{ScopeType: "domain", ScopeValue: scope}}
	}
	runs := []collect.Run{run("r2", "example.com", at(3, 0), at(4, 0)), run("r1", "owasp.org", at(1, 0), at(2, 0))}

	p, err := proposalPage(runs, "www.owasp.org", "", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	for when, want := range map[time.Time]bool{at(1, 30): true, at(2, 5): true, at(2, 30): false, at(3, 30): false,
		at(0, 30): false} {
		if got := p.Keep(when); got != want {
			t.Errorf("kept at %s = %v, want %v", when.Format("15:04"), got, want)
		}
	}
	if p.Limit != proposalsShown || p.Origin(at(3, 30)) != "enumeration of example.com (r2)" || p.Origin(at(6, 0)) != "" {
		t.Errorf("page = %+v, origin %q", p, p.Origin(at(3, 30)))
	}

	if p, err = proposalPage(runs, "", "r2", 5, 1000); err != nil || !p.Keep(at(3, 30)) || p.Keep(at(1, 30)) ||
		p.Offset != 5 || p.Limit != maxProposalsShown {
		t.Errorf("page of a run = %+v (%v)", p, err)
	}
	if p, err = proposalPage(nil, "", "", 0, 0); err != nil || p.Keep != nil {
		t.Errorf("page of everything = %+v (%v)", p, err)
	}
	if _, err = proposalPage(runs, "utica.edu", "", 0, 0); err == nil || !strings.Contains(err.Error(), "started no") {
		t.Errorf("a target never enumerated: %v", err)
	}
	if _, err = proposalPage(runs, "owasp.org", "r1", 0, 0); err == nil {
		t.Error("target and run_id were taken together")
	}
}
