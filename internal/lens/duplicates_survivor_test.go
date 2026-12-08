// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// The record of a renamed organization, whose registry identity has lapsed,
// gives way to the current one however much was recorded under it; with no
// registry status to go by, evidence decides.
func TestChooseSurvivorPrefersTheCurrentRecord(t *testing.T) {
	profile := func(id string, evidence int, statuses ...string) *orgProfile {
		p := &orgProfile{asset: graph.Asset{ID: id}, evidence: evidence, ids: map[string]map[string]bool{}}
		for _, s := range statuses {
			p.noteRegistryStatus(s)
		}
		return p
	}

	former := profile("10", 40, "LAPSED")
	current := profile("20", 12)
	if s, d := chooseSurvivor(former, current); s != current || d != former {
		t.Errorf("survivor = %s, want the current record", s.asset.ID)
	}
	if s, _ := chooseSurvivor(current, former); s != current {
		t.Errorf("survivor = %s with the arguments swapped", s.asset.ID)
	}

	reissued := profile("10", 40, "LAPSED", "ISSUED")
	if s, _ := chooseSurvivor(reissued, current); s != reissued {
		t.Error("a record with a current identifier lost to one with less evidence")
	}
	if s, _ := chooseSurvivor(profile("10", 40), current); s.asset.ID != "10" {
		t.Error("evidence did not decide between two records without registry status")
	}
	if s, _ := chooseSurvivor(profile("10", 5, "PENDING_ARCHIVAL"), profile("20", 3, "Retired")); s.asset.ID != "10" {
		t.Error("a retired record survived one still pending archival")
	}
}
